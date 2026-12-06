//! Engine-level integration tests: drive `FlashEngine` directly (NoAuth) against
//! an in-process sovd-api server with a simulated flash backend. Mirrors
//! `orchestrator/tests/campaign_tests.rs` but exercises the lifted execution
//! core without the campaign adapter or UDS unlock (the test backend doesn't
//! enforce security, exactly as the engine's `NoAuth` path assumes).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::RwLock;
use sovd_core::error::{BackendError, BackendResult};
use sovd_core::models::{
    Capabilities, DataValue, EntityInfo, FaultFilter, FaultsResult, OperationExecution,
    OperationInfo, ParameterInfo, SecurityMode, SecurityState, SessionMode,
};
use sovd_core::{
    ActivationState, DiagnosticBackend, EntityStatus, EntityStatusBody, FlashProgress, FlashState,
    FlashStatus, PackageInfo, PackageStatus, VerifyResult,
};

#[cfg(feature = "dialect-legacy")]
use sumo_sovd_flash_engine::BaseResolver;
use sumo_sovd_flash_engine::{
    CameUp, CampaignStep, Dialect, EcuState, EcuStatus, EngineError, EngineTimeouts, FlashEngine,
    FlashJob, FlashPlan, HealthCheck, NoAuth, Payload, PayloadSource, UpdateType,
};

// Off-board toolkit — builds + signs a real SUIT disable envelope so the
// engine's own validate/classify path (not the opaque-firmware fallback) runs.
use sumo_offboard::image_builder::ImageManifestBuilder;
use sumo_offboard::keygen;

// =============================================================================
// Test backend — simulates the flash lifecycle in-memory.
// =============================================================================

struct TestBackend {
    info: EntityInfo,
    caps: Capabilities,
    session: RwLock<String>,
    security_unlocked: RwLock<bool>,
    packages: RwLock<Vec<(String, Vec<u8>)>>,
    flash_state: RwLock<FlashState>,
    transfer_counter: AtomicU32,
    reset_count: AtomicU32,
    /// Heartbeat boot_id surfaced in `/status`; `ecu_reset` bumps it to simulate
    /// a fresh guest lifetime (the reboot the orchestrator witnesses).
    boot_id: AtomicU32,
    /// Whether `/status` carries that heartbeat `boot_id` at all — a component
    /// with no lifetime id of its own (a key store reloading in place) does not.
    heartbeat: bool,
    /// Node-wide per-boot nonce surfaced as `x-runtime.node_boot_id` — the
    /// unmissable node-reboot witness. `None` (the default) leaves it off the
    /// wire, like an MM that predates the field. SHARED across the node's
    /// backends, so one node restart rotates it for every component.
    node_boot: Option<Arc<AtomicU32>>,
    /// What `/status` reports. A component the campaign just REMOVED (disabled)
    /// never comes back `Ready` — the case the removal witness must tolerate.
    status: RwLock<EntityStatus>,
    update_mode: RwLock<Option<(bool, String)>>,
    fail_flash: RwLock<Option<String>>,
    /// The executor shape the device reports (`update_shape`); `"unknown"` (the
    /// default) states no `capabilities.x-update`.
    shape: &'static str,
    /// Where the device settles this component's updates (served on `/v1`).
    scope: sovd_core::VerdictScope,
    /// How long `finalize_flash` takes — an update stays in the middle of its
    /// execute meanwhile.
    finalize_delay: std::time::Duration,
    /// The reset kind the component declares (served as `x-ota-reset-kind`).
    reset_kind: sovd_core::ResetKind,
    /// Whether `finalize_flash` leaves the update in effect (`Activated`, served
    /// as `EXECUTED`) rather than awaiting a restart.
    in_effect_on_execute: bool,
}

impl TestBackend {
    fn new(id: &str) -> Self {
        Self {
            info: EntityInfo {
                id: id.to_string(),
                name: id.to_string(),
                entity_type: "ecu".to_string(),
                description: None,
                href: format!("/vehicle/v1/components/{id}"),
                status: None,
            },
            caps: Capabilities {
                software_update: true,
                sessions: true,
                security: true,
                ..Default::default()
            },
            session: RwLock::new("default".into()),
            security_unlocked: RwLock::new(false),
            packages: RwLock::new(Vec::new()),
            flash_state: RwLock::new(FlashState::Complete),
            transfer_counter: AtomicU32::new(0),
            reset_count: AtomicU32::new(0),
            boot_id: AtomicU32::new(1),
            heartbeat: true,
            node_boot: None,
            status: RwLock::new(EntityStatus::Ready),
            update_mode: RwLock::new(None),
            fail_flash: RwLock::new(None),
            shape: "unknown",
            scope: sovd_core::VerdictScope::Update,
            finalize_delay: std::time::Duration::ZERO,
            reset_kind: sovd_core::ResetKind::Local,
            in_effect_on_execute: false,
        }
    }

    /// A banked executor whose updates the device settles by `scope` (stated on
    /// `/v1` in each update's status and the component's capabilities); a `Node`
    /// member refuses the per-update verdicts with 409, as the device does.
    #[cfg(feature = "dialect-v1")]
    fn with_scope(mut self, scope: sovd_core::VerdictScope) -> Self {
        self.shape = "banked";
        self.scope = scope;
        self
    }

    /// Report the executor shape `shape` (`banked`, `singleshot`).
    fn with_shape(mut self, shape: &'static str) -> Self {
        self.shape = shape;
        self
    }

    /// Make `finalize_flash` take `delay`.
    #[cfg(feature = "dialect-v1")]
    fn with_finalize_delay(mut self, delay: std::time::Duration) -> Self {
        self.finalize_delay = delay;
        self
    }

    /// Declare `reset_kind` (served as each update's `x-ota-reset-kind`).
    #[cfg(feature = "dialect-v1")]
    fn with_reset_kind(mut self, reset_kind: sovd_core::ResetKind) -> Self {
        self.reset_kind = reset_kind;
        self
    }

    /// Put an update in effect by its execute alone: the update is `EXECUTED`
    /// with no restart.
    #[cfg(feature = "dialect-v1")]
    fn in_effect_on_execute(mut self) -> Self {
        self.in_effect_on_execute = true;
        self
    }

    /// Report the node's shared per-boot nonce as `x-runtime.node_boot_id` — the
    /// witness a node reboot rotates for every component on the node.
    #[cfg(feature = "dialect-legacy")]
    fn with_node_boot(mut self, node_boot: Arc<AtomicU32>) -> Self {
        self.node_boot = Some(node_boot);
        self
    }

    /// Report no heartbeat `boot_id` on `/status` — no lifetime id of its own.
    #[cfg(feature = "dialect-legacy")]
    fn without_heartbeat(mut self) -> Self {
        self.heartbeat = false;
        self
    }

    /// Report a `/status` other than `Ready` — a removed (disabled) component.
    #[cfg(feature = "dialect-legacy")]
    fn with_status(self, status: EntityStatus) -> Self {
        *self.status.write() = status;
        self
    }

    /// Make this backend report `x-ota-update-mode` (supports_rollback +
    /// reset_kind) — for the no-mix guard + committed-singleshot reset tests.
    fn set_update_mode(&self, supports_rollback: bool, reset_kind: &str) {
        *self.update_mode.write() = Some((supports_rollback, reset_kind.to_string()));
    }

    fn reset_count(&self) -> u32 {
        self.reset_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DiagnosticBackend for TestBackend {
    fn entity_info(&self) -> &EntityInfo {
        &self.info
    }
    fn capabilities(&self) -> &Capabilities {
        &self.caps
    }
    async fn list_parameters(&self) -> BackendResult<Vec<ParameterInfo>> {
        Ok(vec![])
    }
    async fn read_data(&self, param_ids: &[String]) -> BackendResult<Vec<DataValue>> {
        if param_ids.iter().any(|p| p == "x-ota-update-mode") {
            if let Some((supports_rollback, reset_kind)) = self.update_mode.read().clone() {
                return Ok(vec![DataValue::new(
                    "x-ota-update-mode",
                    "x-ota-update-mode",
                    serde_json::json!({
                        "update_mode": if supports_rollback { "banked" } else { "singleshot" },
                        "supports_rollback": supports_rollback,
                        "reset_kind": reset_kind,
                    }),
                )]);
            }
        }
        Ok(vec![])
    }
    async fn get_faults(&self, _filter: Option<&FaultFilter>) -> BackendResult<FaultsResult> {
        Ok(FaultsResult {
            faults: vec![],
            status_availability_mask: None,
        })
    }
    async fn list_operations(&self) -> BackendResult<Vec<OperationInfo>> {
        Ok(vec![])
    }
    async fn start_operation(
        &self,
        _op_id: &str,
        _params: &[u8],
    ) -> BackendResult<OperationExecution> {
        Err(BackendError::NotSupported("start_operation".into()))
    }
    async fn set_session_mode(&self, session: &str) -> BackendResult<SessionMode> {
        *self.session.write() = session.to_string();
        Ok(SessionMode {
            mode: "session".into(),
            session: session.to_string(),
            session_id: if session == "programming" { 2 } else { 1 },
        })
    }
    async fn get_session_mode(&self) -> BackendResult<SessionMode> {
        let current = self.session.read().clone();
        let id = if current == "programming" { 2 } else { 1 };
        Ok(SessionMode {
            mode: "session".into(),
            session: current,
            session_id: id,
        })
    }
    async fn set_security_mode(
        &self,
        value: &str,
        key: Option<&[u8]>,
    ) -> BackendResult<SecurityMode> {
        if value.contains("requestseed") {
            Ok(SecurityMode {
                mode: "security".into(),
                state: SecurityState::SeedAvailable,
                level: Some(1),
                available_levels: Some(vec![1]),
                seed: Some("aabb".into()),
            })
        } else if key.is_some() {
            *self.security_unlocked.write() = true;
            Ok(SecurityMode {
                mode: "security".into(),
                state: SecurityState::Unlocked,
                level: Some(1),
                available_levels: Some(vec![1]),
                seed: None,
            })
        } else {
            Err(BackendError::InvalidRequest("bad security request".into()))
        }
    }
    async fn get_security_mode(&self) -> BackendResult<SecurityMode> {
        let unlocked = *self.security_unlocked.read();
        Ok(SecurityMode {
            mode: "security".into(),
            state: if unlocked {
                SecurityState::Unlocked
            } else {
                SecurityState::Locked
            },
            level: if unlocked { Some(1) } else { None },
            available_levels: Some(vec![1]),
            seed: None,
        })
    }
    async fn receive_package(&self, data: &[u8]) -> BackendResult<String> {
        let id = format!("pkg-{}", self.packages.read().len());
        self.packages.write().push((id.clone(), data.to_vec()));
        Ok(id)
    }
    async fn get_package(&self, package_id: &str) -> BackendResult<PackageInfo> {
        let packages = self.packages.read();
        let (id, data) = packages
            .iter()
            .find(|(id, _)| id == package_id)
            .ok_or_else(|| {
                BackendError::InvalidRequest(format!("package not found: {package_id}"))
            })?;
        Ok(PackageInfo {
            id: id.clone(),
            size: data.len(),
            target_ecu: None,
            version: None,
            status: PackageStatus::Pending,
            created_at: None,
        })
    }
    async fn verify_package(&self, package_id: &str) -> BackendResult<VerifyResult> {
        let packages = self.packages.read();
        if packages.iter().any(|(id, _)| id == package_id) {
            Ok(VerifyResult {
                valid: true,
                checksum: Some("deadbeef".into()),
                algorithm: Some("crc32".into()),
                error: None,
            })
        } else {
            Err(BackendError::InvalidRequest(format!(
                "package not found: {package_id}"
            )))
        }
    }
    async fn start_flash(&self) -> BackendResult<String> {
        if let Some(msg) = self.fail_flash.read().as_ref() {
            return Err(BackendError::Internal(msg.clone()));
        }
        let tid = format!(
            "xfer-{}",
            self.transfer_counter.fetch_add(1, Ordering::SeqCst)
        );
        *self.flash_state.write() = FlashState::AwaitingActivation;
        Ok(tid)
    }
    async fn get_flash_status(&self, transfer_id: &str) -> BackendResult<FlashStatus> {
        let state = *self.flash_state.read();
        Ok(FlashStatus {
            transfer_id: transfer_id.to_string(),
            package_id: "pkg-0".into(),
            state,
            progress: Some(FlashProgress {
                bytes_transferred: 100,
                bytes_total: 100,
                blocks_transferred: 1,
                blocks_total: 1,
                percent: 100.0,
            }),
            error: None,
        })
    }
    async fn list_flash_transfers(&self) -> BackendResult<Vec<FlashStatus>> {
        Ok(vec![])
    }
    async fn finalize_flash(&self) -> BackendResult<()> {
        tokio::time::sleep(self.finalize_delay).await;
        *self.flash_state.write() = if self.in_effect_on_execute {
            FlashState::Activated
        } else {
            FlashState::AwaitingReboot
        };
        Ok(())
    }
    fn update_shape(&self) -> &'static str {
        self.shape
    }
    fn verdict_scope(&self) -> sovd_core::VerdictScope {
        self.scope
    }
    async fn ecu_reset(&self, _reset_type: u8) -> BackendResult<Option<u8>> {
        self.reset_count.fetch_add(1, Ordering::SeqCst);
        // New guest lifetime → a fresh boot_id the orchestrator witnesses via /status.
        self.boot_id.fetch_add(1, Ordering::SeqCst);
        *self.session.write() = "default".into();
        *self.security_unlocked.write() = false;
        *self.flash_state.write() = FlashState::Activated;
        Ok(None)
    }
    async fn read_entity_status(&self) -> BackendResult<EntityStatusBody> {
        let mut runtime = serde_json::Map::new();
        if self.heartbeat {
            runtime.insert(
                "boot_id".into(),
                serde_json::json!(self.boot_id.load(Ordering::SeqCst)),
            );
        }
        if let Some(node_boot) = &self.node_boot {
            runtime.insert(
                "node_boot_id".into(),
                serde_json::json!(format!("boot-{}", node_boot.load(Ordering::SeqCst))),
            );
        }
        let mut extensions = serde_json::Map::new();
        extensions.insert("x-runtime".into(), serde_json::Value::Object(runtime));
        Ok(EntityStatusBody {
            status: *self.status.read(),
            extensions,
            ..Default::default()
        })
    }
    async fn get_activation_state(&self) -> BackendResult<ActivationState> {
        Ok(ActivationState {
            supports_rollback: true,
            state: *self.flash_state.read(),
            active_version: Some("1.0.0".into()),
            previous_version: Some("0.9.0".into()),
            reset_kind: self.reset_kind,
        })
    }
    async fn commit_flash(&self) -> BackendResult<()> {
        *self.flash_state.write() = FlashState::Committed;
        Ok(())
    }
    async fn rollback_flash(&self) -> BackendResult<()> {
        *self.flash_state.write() = FlashState::RolledBack;
        Ok(())
    }
}

// =============================================================================
// Helpers
// =============================================================================

/// Minimal COSE_Key CBOR — Validator::new requires valid CBOR; validate_envelope
/// then returns Err on our non-SUIT test packages (caught as opaque firmware).
fn dummy_trust_anchor() -> Vec<u8> {
    let mut key = vec![0xA3, 0x01, 0x01, 0x20, 0x06, 0x21, 0x58, 0x20];
    key.extend_from_slice(&[0u8; 32]);
    key
}

async fn serve(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = sovd_api::AppState::new(backends);
    let app = sovd_api::create_router(state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), handle)
}

fn engine(server_url: &str) -> FlashEngine {
    FlashEngine::new(
        server_url.to_string(),
        Arc::new(NoAuth),
        dummy_trust_anchor(),
        EngineTimeouts::default(),
        false,
        None,
    )
}

fn plan(jobs: &[(&str, &[u8])]) -> FlashPlan {
    FlashPlan {
        jobs: jobs
            .iter()
            .map(|(id, env)| FlashJob {
                component_id: id.to_string(),
                gateway_id: None,
                envelope: env.to_vec(),
                payloads: vec![],
            })
            .collect(),
    }
}

async fn stage_and_reset(eng: &FlashEngine, p: &FlashPlan) -> Vec<EcuStatus> {
    let mut ecus = eng.stage_all(p).await.unwrap();
    eng.reset_all(&mut ecus).await.unwrap();
    ecus
}

// =============================================================================
// Tests
// =============================================================================

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn engine_flash_and_commit() {
    let backend = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), backend.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let mut ecus = stage_and_reset(&eng, &plan(&[("ecu1", &[0xDE, 0xAD])])).await;
    assert_eq!(ecus.len(), 1);
    assert_eq!(ecus[0].state, EcuState::Activated);
    assert_eq!(ecus[0].component_id, "ecu1");

    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(*backend.flash_state.read(), FlashState::Committed);
    assert_eq!(ecus[0].state, EcuState::Committed);
}

/// Serve the real sovd-api for `ecu1`, logging the suffix of every per-component
/// verdict PUT (`x-update-commit`, `x-ota-commit`, …) and answering 404 on the ones in
/// `not_found` (a host predating them). Returns the base URL, the backend and the log.
#[cfg(feature = "dialect-legacy")]
async fn serve_per_component_verdicts(
    not_found: &'static [&'static str],
) -> (String, Arc<TestBackend>, Arc<RwLock<Vec<String>>>) {
    use axum::response::IntoResponse;
    let backend = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), backend.clone());

    let verdicts = Arc::new(RwLock::new(Vec::<String>::new()));
    let verdicts_l = verdicts.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let verdicts = verdicts_l.clone();
                async move {
                    let path = req.uri().path().to_string();
                    let verb = path.rsplit('/').next().unwrap_or("").to_string();
                    if req.method() == axum::http::Method::PUT
                        && (verb.starts_with("x-update-") || verb.starts_with("x-ota-"))
                    {
                        verdicts.write().push(verb.clone());
                        if not_found.contains(&verb.as_str()) {
                            return (axum::http::StatusCode::NOT_FOUND, "no such route")
                                .into_response();
                        }
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), backend, verdicts)
}

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn per_component_verdict_uses_x_update_commit() {
    // A current host: `commit_one` PUTs `…/updates/{id}/x-update-commit` and nothing
    // else.
    let (url, backend, verdicts) = serve_per_component_verdicts(&[]).await;
    let eng = engine(&url);

    let mut ecus = stage_and_reset(&eng, &plan(&[("ecu1", &[0xDE, 0xAD])])).await;
    assert_eq!(ecus[0].state, EcuState::Activated);

    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(*verdicts.read(), vec!["x-update-commit".to_string()]);
    assert_eq!(*backend.flash_state.read(), FlashState::Committed);
    assert_eq!(ecus[0].state, EcuState::Committed);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn per_component_verdict_falls_back_to_x_ota_commit_on_404() {
    // A host predating the x-update verbs: the per-component
    // `…/updates/{id}/x-update-commit` PUT answers 404, so `commit_one` falls back
    // to `spec_commit` (`…/x-ota-commit`) on the same attached session.
    let (url, backend, verdicts) = serve_per_component_verdicts(&["x-update-commit"]).await;
    let eng = engine(&url);

    let mut ecus = stage_and_reset(&eng, &plan(&[("ecu1", &[0xDE, 0xAD])])).await;
    assert_eq!(ecus[0].state, EcuState::Activated);

    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(
        *verdicts.read(),
        vec!["x-update-commit".to_string(), "x-ota-commit".to_string()],
        "x-update-commit first, then exactly one legacy x-ota-commit PUT"
    );
    assert_eq!(*backend.flash_state.read(), FlashState::Committed);
    assert_eq!(ecus[0].state, EcuState::Committed);
}

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn engine_flash_and_rollback() {
    let backend = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), backend.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let mut ecus = stage_and_reset(&eng, &plan(&[("ecu1", &[0xDE, 0xAD])])).await;
    assert_eq!(ecus[0].state, EcuState::Activated);

    eng.rollback_all(&mut ecus).await.unwrap();
    assert_eq!(*backend.flash_state.read(), FlashState::RolledBack);
}

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn engine_multi_ecu_flash_and_commit() {
    let b1 = Arc::new(TestBackend::new("ecu1"));
    let b2 = Arc::new(TestBackend::new("ecu2"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), b1.clone());
    backends.insert("ecu2".into(), b2.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let mut ecus = stage_and_reset(&eng, &plan(&[("ecu1", &[0x01]), ("ecu2", &[0x02])])).await;
    assert_eq!(ecus.len(), 2);
    assert!(ecus.iter().all(|e| e.state == EcuState::Activated));

    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(*b1.flash_state.read(), FlashState::Committed);
    assert_eq!(*b2.flash_state.read(), FlashState::Committed);
}

#[tokio::test]
async fn engine_transfer_failure_aborts_without_rollback() {
    let b1 = Arc::new(TestBackend::new("ecu1"));
    let b2 = Arc::new(TestBackend::new("ecu2"));
    *b2.fail_flash.write() = Some("simulated flash failure".into());
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), b1.clone());
    backends.insert("ecu2".into(), b2.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let err = eng
        .stage_all(&plan(&[("ecu1", &[0x01]), ("ecu2", &[0x02])]))
        .await;
    assert!(err.is_err(), "stage_all should fail when ecu2 fails");
    // ecu2's registration failed in the transfer phase: ecu1 was prepared, never
    // executed (finalized), and is aborted — nothing to roll back.
    assert_eq!(*b1.flash_state.read(), FlashState::AwaitingActivation);
}

/// Serve the real sovd-api for `backends` behind the device's per-NODE owed-reboot
/// gate: once a component of `arming` (`requires_ecu_reset`, banked) has
/// executed, every further `/updates` registration and upload is refused 409 —
/// prepare and execute are not gated. Returns the URL, whether the gate armed,
/// and the registrations in order.
#[cfg(feature = "dialect-legacy")]
async fn serve_owed_reboot_gate(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    arming: &'static [&'static str],
) -> (String, Arc<AtomicBool>, Arc<RwLock<Vec<String>>>) {
    use axum::response::IntoResponse;
    let armed = Arc::new(AtomicBool::new(false));
    let opens = Arc::new(RwLock::new(Vec::<String>::new()));
    let (armed_l, opens_l) = (armed.clone(), opens.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (armed, opens) = (armed_l.clone(), opens_l.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    let is_open = method == axum::http::Method::POST && path.ends_with("/updates");
                    let is_upload = path.contains("/bulk-data/")
                        || (method == axum::http::Method::POST && path.ends_with("/bulk-data"));
                    if (is_open || is_upload) && armed.load(Ordering::SeqCst) {
                        // The device gate: no new flash while a reboot is owed.
                        return (
                            axum::http::StatusCode::CONFLICT,
                            "node owes an activation reboot for [\"host\"] — reboot or \
                             roll back before starting a new flash",
                        )
                            .into_response();
                    }
                    if is_open {
                        if let Some(id) = path
                            .strip_prefix("/vehicle/v1/components/")
                            .and_then(|s| s.strip_suffix("/updates"))
                        {
                            opens.write().push(id.to_string());
                        }
                    }
                    let resp = next.run(req).await;
                    // An arming component's execute arms the node.
                    let arms = arming
                        .iter()
                        .any(|c| path.starts_with(&format!("/vehicle/v1/components/{c}/updates/")));
                    if arms && path.ends_with("/execute") {
                        armed.store(true, Ordering::SeqCst);
                    }
                    resp
                }
            },
        ),
    );
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), armed, opens)
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn stage_all_transfers_every_component_before_the_owed_reboot_gate_arms() {
    // Field bug (autoloader, 2026-08-21): one step carried host
    // (requires_ecu_reset, banked) + vm1 (local, banked). Staged one at a time in
    // plan order, host went FIRST; its execute armed the device's owed-reboot
    // gate, and vm1's open_update was then refused 409 — the engine rolled the
    // whole step back. A step now registers, uploads and prepares every component
    // before it executes any, so plan order holds and the gate never sees an open
    // after the arm.
    let host = Arc::new(TestBackend::new("host"));
    host.set_update_mode(true, "requires_ecu_reset");
    let vm1 = Arc::new(TestBackend::new("vm1"));
    vm1.set_update_mode(true, "local");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("host".into(), host);
    backends.insert("vm1".into(), vm1);
    let (url, armed, opens) = serve_owed_reboot_gate(backends, &["host"]).await;

    let statuses = engine(&url)
        .stage_all(&plan(&[("host", &[0x01]), ("vm1", &[0x02])]))
        .await
        .expect("every registration lands before the node is armed");

    assert!(
        statuses.iter().all(|e| e.state == EcuState::Staged),
        "every component staged to awaiting-verdict, got {statuses:?}"
    );
    assert!(armed.load(Ordering::SeqCst), "host must have executed");
    assert_eq!(
        *opens.read(),
        vec!["host".to_string(), "vm1".to_string()],
        "registrations in plan order"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn stage_all_stages_two_node_reboot_components_of_one_node() {
    // Two `requires_ecu_reset` components in one step: with one-at-a-time
    // staging the first's execute armed the node and the second's registration
    // was refused, whatever the order. Transferring both before arming either
    // passes the gate.
    let host = Arc::new(TestBackend::new("host"));
    host.set_update_mode(true, "requires_ecu_reset");
    let rt = Arc::new(TestBackend::new("rt"));
    rt.set_update_mode(true, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("host".into(), host);
    backends.insert("rt".into(), rt);
    let (url, armed, opens) = serve_owed_reboot_gate(backends, &["host", "rt"]).await;

    let statuses = engine(&url)
        .stage_all(&plan(&[("host", &[0x01]), ("rt", &[0x02])]))
        .await
        .expect("both node-reboot components staged");

    assert!(
        statuses.iter().all(|e| e.state == EcuState::Staged),
        "{statuses:?}"
    );
    assert!(armed.load(Ordering::SeqCst));
    assert_eq!(*opens.read(), vec!["host".to_string(), "rt".to_string()]);
}

/// Serve the real sovd-api with a middleware that reproduces the trial-recovery
/// wire: the FIRST `/updates` open is refused "in trial mode"; the NODE-level
/// `x-update-state` probe answers `state_reply` (`Some(json)` ⇒ 200, `None`
/// ⇒ 404); `x-ota-force-rollback` is counted and answered 204; every later open
/// passes through to the real router. Returns `(url, force_rollback_hits,
/// open_attempts, handle)`.
async fn serve_trial_recovery(
    state_reply: Option<serde_json::Value>,
) -> (
    String,
    Arc<AtomicU32>,
    Arc<AtomicU32>,
    tokio::task::JoinHandle<()>,
) {
    serve_trial_recovery_at("/vehicle/v1/data/x-update-state", state_reply).await
}

/// `serve_trial_recovery` with the state reply served at `state_path` instead;
/// `x-update-state` still answers 404 when it is not `state_path` (a host
/// predating the x-update aliases).
async fn serve_trial_recovery_at(
    state_path: &'static str,
    state_reply: Option<serde_json::Value>,
) -> (
    String,
    Arc<AtomicU32>,
    Arc<AtomicU32>,
    tokio::task::JoinHandle<()>,
) {
    use axum::response::IntoResponse;
    let backend = Arc::new(TestBackend::new("vm1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), backend);

    let rollbacks = Arc::new(AtomicU32::new(0));
    let opens = Arc::new(AtomicU32::new(0));
    let state_reply = Arc::new(state_reply);
    let (rollbacks_l, opens_l, state_l) = (rollbacks.clone(), opens.clone(), state_reply.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (rollbacks, opens, state) =
                    (rollbacks_l.clone(), opens_l.clone(), state_l.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    // NODE-level update-state probe — a sumo-mm vendor route the
                    // reference sovd-api doesn't carry, served here.
                    if method == axum::http::Method::GET
                        && (path == "/vehicle/v1/data/x-update-state" || path == state_path)
                    {
                        return match &*state {
                            Some(v) if path == state_path => axum::Json(v.clone()).into_response(),
                            _ => (axum::http::StatusCode::NOT_FOUND, "no such resource")
                                .into_response(),
                        };
                    }
                    // Count + answer the trial-recovery rollback (204, like the device).
                    if method == axum::http::Method::PUT && path.ends_with("/x-ota-force-rollback")
                    {
                        rollbacks.fetch_add(1, Ordering::SeqCst);
                        return axum::http::StatusCode::NO_CONTENT.into_response();
                    }
                    // First open refused "in trial mode" (drives the recovery path);
                    // any later open passes through to the real router. `fetch_add`
                    // counts every open POST; only the first (== 0) is refused.
                    if method == axum::http::Method::POST
                        && path.ends_with("/updates")
                        && opens.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        return (
                            axum::http::StatusCode::CONFLICT,
                            "start_flash refused: bank set is in trial mode",
                        )
                            .into_response();
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), rollbacks, opens, handle)
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn open_refused_in_trial_with_confirming_state_rolls_back_and_retries() {
    // x-update-state confirms vm1 is genuinely mid-trial ⇒ the EXISTING
    // recovery fires: force_rollback once, then the open is retried and staging
    // completes.
    let (url, rollbacks, opens, _h) = serve_trial_recovery(Some(serde_json::json!({
        "phase": "Trial",
        "components": ["vm1"],
    })))
    .await;
    let eng = engine(&url);

    let statuses = eng
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await
        .expect("confirmed in-trial ⇒ rollback + reopen succeeds");

    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        1,
        "force_rollback must fire exactly once on a confirmed trial"
    );
    assert!(
        opens.load(Ordering::SeqCst) >= 2,
        "open must be retried after the rollback"
    );
    assert_ne!(
        statuses[0].state,
        EcuState::Failed,
        "staging succeeds after recovery, got {statuses:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn trial_recovery_probe_falls_back_to_x_ota_update_state() {
    // A host predating the x-update aliases: `x-update-state` 404s and the state is
    // served only at the legacy `x-ota-update-state`. The probe falls back, sees the
    // confirmed trial, and the recovery fires exactly as on the alias.
    let (url, rollbacks, opens, _h) = serve_trial_recovery_at(
        "/vehicle/v1/data/x-ota-update-state",
        Some(serde_json::json!({
            "phase": "Trial",
            "components": ["vm1"],
        })),
    )
    .await;
    let eng = engine(&url);

    let statuses = eng
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await
        .expect("legacy-confirmed in-trial ⇒ rollback + reopen succeeds");

    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        1,
        "force_rollback must fire exactly once on a confirmed trial"
    );
    assert!(
        opens.load(Ordering::SeqCst) >= 2,
        "open must be retried after the rollback"
    );
    assert_ne!(
        statuses[0].state,
        EcuState::Failed,
        "staging succeeds after recovery, got {statuses:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn open_refused_in_trial_but_state_idle_does_not_roll_back() {
    // The refusal said "trial mode" but x-update-state reports Idle (nothing
    // in trial) — a stale message / different gate. Rollback is destructive, so it
    // must NOT fire; the refusal is surfaced with the observed state.
    let (url, rollbacks, _opens, _h) = serve_trial_recovery(Some(serde_json::json!({
        "phase": "Idle",
        "components": [],
    })))
    .await;
    let eng = engine(&url);

    let err = eng
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await
        .unwrap_err();

    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        0,
        "no rollback when the observed state is not an open trial"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("phase=Idle") && msg.contains("not auto-rolling back"),
        "error must carry the observed state: {msg}"
    );
}

#[tokio::test]
async fn open_refused_in_trial_but_state_probe_fails_does_not_roll_back() {
    // The update-state probe 404s (an older device lacking the resource). Without
    // positive confirmation the destructive rollback must NOT fire — the recovery
    // no longer auto-triggers for such devices (deliberate); the error notes the
    // failed probe.
    let (url, rollbacks, _opens, _h) = serve_trial_recovery(None).await;
    let eng = engine(&url);

    let err = eng
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await
        .unwrap_err();

    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        0,
        "no rollback when the state probe fails"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("probe") && msg.contains("not auto-rolling back"),
        "error must note the failed state probe: {msg}"
    );
}

// =============================================================================
// Per-part resume — upload only the parts the component's staging bank lacks
// =============================================================================

/// Digest the resume tests' manifest states for part `n` (any 32 bytes do — the
/// test backend never checks payload content).
fn part_digest(n: u8) -> Vec<u8> {
    vec![n; 32]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A signed three-part (`#a`, `#b`, `#c`) firmware job for `vm1`, plus the trust
/// anchor that validates it (so the SUIT path, not the opaque fallback, runs).
/// The manifest's component uris are content addresses (`sha256:<outer>`), as a
/// built envelope carries — only the payloads say `#<part>`.
fn three_part_job() -> (FlashJob, Vec<u8>) {
    use sumo_offboard::image_builder::{ComponentSpec, MultiComponentBuilder};
    let signing_key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let mut builder = MultiComponentBuilder::new()
        .sequence_number(1)
        .signing_time(1_700_000_000);
    for (n, name) in [(1, "a"), (2, "b"), (3, "c")] {
        builder = builder.add_component(ComponentSpec {
            id: vec![name.to_string()],
            digest: part_digest(n),
            size: 4,
            uri: format!("sha256:{}", hex(&[0xC0 + n; 32])),
            encryption_info: None,
        });
    }
    let envelope = builder.build(&signing_key).unwrap();
    let payloads = ["#a", "#b", "#c"]
        .iter()
        .map(|uri| Payload {
            uri: uri.to_string(),
            source: PayloadSource::Bytes(vec![0xAB; 4]),
        })
        .collect();
    let job = FlashJob {
        component_id: "vm1".to_string(),
        gateway_id: None,
        envelope,
        payloads,
    };
    (job, signing_key.public_key_bytes())
}

/// Serve the real sovd-api for `vm1` with the NODE-level `x-update-state`
/// answering `state_reply` (`Some(json)` ⇒ 200, `None` ⇒ 404, as is the legacy
/// alias) and every non-manifest part PUT logged by its decoded part id.
async fn serve_part_resume(
    state_reply: Option<serde_json::Value>,
) -> (
    String,
    Arc<RwLock<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use axum::response::IntoResponse;
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), Arc::new(TestBackend::new("vm1")));

    let puts = Arc::new(RwLock::new(Vec::new()));
    let state_reply = Arc::new(state_reply);
    let (puts_l, state_l) = (puts.clone(), state_reply.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (puts, state) = (puts_l.clone(), state_l.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    if method == axum::http::Method::GET
                        && path.starts_with("/vehicle/v1/data/")
                        && path.ends_with("update-state")
                    {
                        return match &*state {
                            Some(v) if path == "/vehicle/v1/data/x-update-state" => {
                                axum::Json(v.clone()).into_response()
                            }
                            _ => (axum::http::StatusCode::NOT_FOUND, "no such resource")
                                .into_response(),
                        };
                    }
                    if method == axum::http::Method::PUT {
                        if let Some((_, part)) = path.split_once("/bulk-data/") {
                            let part = part.replace("%23", "#");
                            if part != "manifest" {
                                puts.write().push(part);
                            }
                        }
                    } else if method == axum::http::Method::POST && path.ends_with("/bulk-data") {
                        // The part is named by the quoted `filename` of the
                        // part's Content-Disposition (`\` escapes `"` and `\`).
                        let disp = req
                            .headers()
                            .get(axum::http::header::CONTENT_DISPOSITION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        if let Some((_, quoted)) = disp.split_once("filename=\"") {
                            let mut part = String::new();
                            let mut chars = quoted.chars();
                            while let Some(c) = chars.next() {
                                match c {
                                    '"' => break,
                                    '\\' => part.extend(chars.next()),
                                    c => part.push(c),
                                }
                            }
                            if part != "manifest" {
                                puts.write().push(part);
                            }
                        }
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), puts, handle)
}

/// Stage the three-part job against `state_reply`; return the payload PUT log.
async fn staged_parts(state_reply: Option<serde_json::Value>) -> Vec<String> {
    let (job, trust_anchor) = three_part_job();
    let (url, puts, _h) = serve_part_resume(state_reply).await;
    let eng = FlashEngine::new(
        url,
        Arc::new(NoAuth),
        trust_anchor,
        EngineTimeouts::default(),
        false,
        None,
    );
    let ecus = eng.stage_all(&FlashPlan { jobs: vec![job] }).await.unwrap();
    assert_ne!(ecus[0].state, EcuState::Failed, "staging failed: {ecus:?}");
    let log = puts.read().clone();
    log
}

/// An x-update-state whose `vm1` inactive bank holds `images`.
fn state_with_inactive(inactive: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "phase": "Staging",
        "components": [],
        "banks": [ { "id": "vm1", "active": null, "inactive": inactive,
                     "in_trial": false, "pending_reset": false } ],
    })
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn part_resume_skips_a_part_the_bank_already_holds() {
    // `#b` survived an interrupted attempt (unsealed bank) ⇒ only `#a` and `#c` go.
    let parts = staged_parts(Some(state_with_inactive(serde_json::json!({
        "bank": "B",
        "images": { "b": { "size": 4, "sha256": hex(&part_digest(2)) } },
        "sealed": false,
    }))))
    .await;
    assert_eq!(parts, vec!["#a".to_string(), "#c".to_string()]);
}

#[tokio::test]
async fn part_resume_uploads_every_part_when_state_is_not_served() {
    let parts = staged_parts(None).await;
    assert_eq!(parts, vec!["#a", "#b", "#c"]);
}

#[tokio::test]
async fn part_resume_uploads_every_part_when_nothing_is_staged() {
    let parts = staged_parts(Some(state_with_inactive(serde_json::Value::Null))).await;
    assert_eq!(parts, vec!["#a", "#b", "#c"]);
}

#[tokio::test]
async fn part_resume_uploads_a_present_part_whose_digest_differs() {
    // A `b` from some other release is staged — matched by digest, not name, so
    // the campaign's `#b` is still sent.
    let parts = staged_parts(Some(state_with_inactive(serde_json::json!({
        "bank": "B",
        "images": { "b": { "size": 4, "sha256": hex(&part_digest(9)) } },
        "sealed": false,
    }))))
    .await;
    assert_eq!(parts, vec!["#a", "#b", "#c"]);
}

#[tokio::test]
async fn engine_reboots_committed_singleshot_with_reset_kind() {
    // A singleshot component (e.g. RT/M7) commits in stage_all but still needs a
    // reboot to RUN the new firmware. reset_all must reset it — driven by the
    // reset_kind it declares on x-ota-update-mode — with no trial/verdict.
    let backend = Arc::new(TestBackend::new("rt"));
    backend.set_update_mode(false, "local");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), backend.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    // As stage_all leaves a singleshot component: Committed, carrying its update_id.
    let mut ecus = vec![EcuStatus {
        component_id: "rt".into(),
        gateway_id: None,
        state: EcuState::Committed,
        update_type: UpdateType::Firmware,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: Some("xfer-0".into()),
    }];
    eng.reset_all(&mut ecus).await.unwrap();

    assert!(
        backend.reset_count() >= 1,
        "committed singleshot with reset_kind must be rebooted by reset_all"
    );
    assert_eq!(
        ecus[0].state,
        EcuState::Committed,
        "singleshot stays committed — no trial/verdict"
    );
}

/// How the mocked node answers the committed-singleshot restart PUT.
#[cfg(feature = "dialect-legacy")]
#[derive(Clone, Copy)]
enum Restart {
    /// 202 Accepted + a rotated node nonce — the device's async restart.
    RotatesNonce,
    /// The connection dies with no reply at all, and the node reboots anyway —
    /// the kernel-direct reboot beating the response out the door.
    DropsConnection,
    /// 202 Accepted, but the node never actually reboots (nonce unchanged) — the
    /// fail-closed case no witness may pass.
    NeverReboots,
}

/// Serve the real sovd-api behind a middleware that plays the NODE restart the
/// committed-singleshot branch issues (`PUT /vehicle/v1/status/restart`) per
/// `restart`, and records every component `/status` GET so a test can prove WHICH
/// component was polled as the reboot witness.
#[cfg(feature = "dialect-legacy")]
async fn serve_node_restart(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    node_boot: Arc<AtomicU32>,
    restart: Restart,
) -> (
    String,
    Arc<RwLock<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use axum::response::IntoResponse;
    let polls = Arc::new(RwLock::new(Vec::<String>::new()));
    let (boot_l, polls_l) = (node_boot.clone(), polls.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (node_boot, polls) = (boot_l.clone(), polls_l.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    if method == axum::http::Method::PUT && path == "/vehicle/v1/status/restart" {
                        if !matches!(restart, Restart::NeverReboots) {
                            // The node reboots: a fresh per-kernel-boot nonce.
                            node_boot.fetch_add(1, Ordering::SeqCst);
                        }
                        if matches!(restart, Restart::DropsConnection) {
                            // No reply at all: panicking here unwinds THIS
                            // connection's task, so hyper drops the socket without
                            // writing a response — what the client sees when the
                            // kernel-direct reboot cuts the PUT. (The panic line in
                            // the test log is the simulation, not a failure; axum
                            // keeps accepting on every other connection.)
                            panic!("simulated mid-request reboot: connection dropped");
                        }
                        // The device's restart is async: 202 now, reboot moments later.
                        return axum::http::StatusCode::ACCEPTED.into_response();
                    }
                    if method == axum::http::Method::GET {
                        if let Some(id) = path
                            .strip_prefix("/vehicle/v1/components/")
                            .and_then(|s| s.strip_suffix("/status"))
                        {
                            polls.write().push(id.to_string());
                        }
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), polls, handle)
}

/// The engine with a SHORT node-reset budget: these tests assert the flow
/// completes (or fails) on the WITNESS, so the 300s field budget would only make
/// a regression take 300s to report itself.
#[cfg(feature = "dialect-legacy")]
fn engine_with_reset_budget(server_url: &str, ecu_reset_activation_secs: u64) -> FlashEngine {
    FlashEngine::new(
        server_url.to_string(),
        Arc::new(NoAuth),
        dummy_trust_anchor(),
        EngineTimeouts {
            local_reset_secs: 180,
            ecu_reset_activation_secs,
        },
        false,
        None,
    )
}

/// As `stage_all` leaves a committed singleshot component: Committed, carrying
/// its update_id, with the update type the manifest classified as.
#[cfg(feature = "dialect-legacy")]
fn committed_singleshot(component_id: &str, update_type: UpdateType) -> EcuStatus {
    EcuStatus {
        component_id: component_id.into(),
        gateway_id: None,
        state: EcuState::Committed,
        update_type,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: Some("xfer-0".into()),
    }
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn removal_node_reset_is_witnessed_by_the_reboot_not_by_readiness() {
    // Field bug: a committed Removal (disable) that requires a node reset was
    // witnessed with the component ITSELF as witness under the ready-rule — but a
    // removed component never reports `ready` again, so every run burned the full
    // 300s activation budget and failed. The node reboot (rotated node_boot_id,
    // read back off a device answering /status) is the witness for a removal.
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt = Arc::new(
        TestBackend::new("rt")
            .with_node_boot(node_boot.clone())
            .with_status(EntityStatus::NotReady),
    );
    rt.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), rt);
    let (url, _polls, _h) = serve_node_restart(backends, node_boot, Restart::RotatesNonce).await;
    let eng = engine_with_reset_budget(&url, 10);

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Removal)];
    eng.reset_all(&mut ecus)
        .await
        .expect("a rotated node_boot_id is the whole witness for an all-Removal group");

    assert_eq!(
        ecus[0].state,
        EcuState::Committed,
        "a removal stays committed — no trial/verdict"
    );
    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_reset_tolerates_the_restart_call_dying_mid_request() {
    // The device reboots kernel-direct, so the restart PUT's connection dies
    // before the response flushes whenever the reboot wins the race. That is the
    // reboot happening — the witness poll (not the PUT's reply) is the arbiter.
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt = Arc::new(TestBackend::new("rt").with_node_boot(node_boot.clone()));
    rt.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), rt);
    let (url, _polls, _h) = serve_node_restart(backends, node_boot, Restart::DropsConnection).await;
    let eng = engine_with_reset_budget(&url, 10);

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Firmware)];
    eng.reset_all(&mut ecus)
        .await
        .expect("a dropped restart connection is the reboot, not a failure");

    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
}

/// Serve the real sovd-api as a node that goes away on its node restart: the
/// `PUT /vehicle/v1/status/restart` answers 202, rotates `node_boot`, and sets the
/// returned flag; the next `down_requests` requests then die with no reply (the
/// same connection drop `Restart::DropsConnection` plays — a connect-level
/// failure to the client). `u32::MAX` ⇒ this base never answers again.
#[cfg(feature = "dialect-legacy")]
async fn serve_node_that_goes_away(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    node_boot: Arc<AtomicU32>,
    down_requests: u32,
) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
    use axum::response::IntoResponse;
    let restarted = Arc::new(AtomicBool::new(false));
    let down_left = Arc::new(AtomicU32::new(down_requests));
    let (boot_l, restarted_l) = (node_boot.clone(), restarted.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (node_boot, restarted, down_left) =
                    (boot_l.clone(), restarted_l.clone(), down_left.clone());
                async move {
                    if restarted.load(Ordering::SeqCst)
                        && down_left
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                            .is_ok()
                    {
                        panic!("simulated node down after restart: connection dropped");
                    }
                    if req.method() == axum::http::Method::PUT
                        && req.uri().path() == "/vehicle/v1/status/restart"
                    {
                        node_boot.fetch_add(1, Ordering::SeqCst);
                        restarted.store(true, Ordering::SeqCst);
                        return axum::http::StatusCode::ACCEPTED.into_response();
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), restarted, handle)
}

/// Answers `before` until the node restart was issued, `after` from then on —
/// the caller's view of where the device answers.
#[cfg(feature = "dialect-legacy")]
struct MovesOnRestart {
    restarted: Arc<AtomicBool>,
    before: String,
    after: Option<String>,
}
#[cfg(feature = "dialect-legacy")]
#[async_trait]
impl BaseResolver for MovesOnRestart {
    async fn resolve(&self) -> Option<String> {
        if self.restarted.load(Ordering::SeqCst) {
            self.after.clone()
        } else {
            Some(self.before.clone())
        }
    }
}

/// A committed singleshot `rt` declaring `requires_ecu_reset` on node A, which
/// goes away on the node restart; the same component answers ready on node B
/// (another 127.0.0.1 port) with the rotated node boot id.
#[cfg(feature = "dialect-legacy")]
async fn node_moving_to_another_base() -> (String, String, Arc<AtomicBool>) {
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt_a = Arc::new(TestBackend::new("rt").with_node_boot(node_boot.clone()));
    rt_a.set_update_mode(false, "requires_ecu_reset");
    let mut a: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    a.insert("rt".into(), rt_a);
    let (url_a, restarted, _ha) = serve_node_that_goes_away(a, node_boot.clone(), u32::MAX).await;
    let mut b: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    b.insert(
        "rt".into(),
        Arc::new(TestBackend::new("rt").with_node_boot(node_boot)),
    );
    let (url_b, _hb) = serve(b).await;
    (url_a, url_b, restarted)
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn device_moves_to_another_base_after_the_node_restart() {
    // Field bug: the device serves http while unprovisioned and https only after
    // the node restart, so the witness wait kept polling the dead pre-restart
    // base. With a resolver the engine follows the device to its new base — for
    // the witness and for everything after it.
    let (url_a, url_b, restarted) = node_moving_to_another_base().await;
    let eng = engine_with_reset_budget(&url_a, 10).with_base_resolver(Arc::new(MovesOnRestart {
        restarted,
        before: url_a.clone(),
        after: Some(url_b.clone()),
    }));

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Firmware)];
    eng.reset_all(&mut ecus)
        .await
        .expect("the rotated node boot id on the new base is the witness");

    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
    assert_eq!(
        eng.server_url(),
        url_b,
        "the engine must stay on the new base"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn device_moving_base_without_a_resolver_fails_the_witness() {
    // Pins the behaviour without a resolver: the base is fixed, so the dead
    // pre-restart base is polled until the activation deadline.
    let (url_a, _url_b, _restarted) = node_moving_to_another_base().await;
    let eng = engine_with_reset_budget(&url_a, 3);

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Firmware)];
    let err = eng.reset_all(&mut ecus).await;

    assert!(
        matches!(err, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no reboot witness: boot id(s) captured but never rotated and down observed \
                but the node never came back ready"),
        "got {err:?}"
    );
    assert_eq!(eng.server_url(), url_a);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn resolver_answering_nowhere_keeps_polling_the_old_base() {
    // A resolver that cannot place the device yet (None) changes nothing: the
    // wait keeps polling the old base, which comes back on the same base with a
    // rotated node boot id.
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt = Arc::new(TestBackend::new("rt").with_node_boot(node_boot.clone()));
    rt.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), rt);
    let (url, restarted, _h) = serve_node_that_goes_away(backends, node_boot, 2).await;
    let eng = engine_with_reset_budget(&url, 10).with_base_resolver(Arc::new(MovesOnRestart {
        restarted,
        before: url.clone(),
        after: None,
    }));

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Firmware)];
    eng.reset_all(&mut ecus)
        .await
        .expect("the old base came back rotated");

    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
    assert_eq!(eng.server_url(), url);
}

/// How the mocked server answers a component restart
/// (`PUT /vehicle/v1/components/{id}/status/restart`). None of them touches the
/// backend, so the component's heartbeat boot id never rotates — the witness
/// must come from the server going down, or not at all.
#[cfg(feature = "dialect-legacy")]
#[derive(Clone, Copy)]
enum ComponentRestart {
    /// Answers the restart, then the whole server process goes away for good.
    AnswersThenGoesAway,
    /// The restart call itself dies with no reply, and the server stays away.
    DropsAndGoesAway,
    /// Answers the restart and stays up, but nothing restarts.
    AnswersAndStaysUp,
    /// As `AnswersAndStaysUp`, but `/status` answers 500 until the restart.
    StatusFailsUntilRestart,
}

/// Serve the real sovd-api, playing the component restart per `restart`. The
/// returned flag is set once the restart was requested.
#[cfg(feature = "dialect-legacy")]
async fn serve_component_restart(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    restart: ComponentRestart,
) -> (String, Arc<AtomicBool>, tokio::task::JoinHandle<()>) {
    use axum::response::IntoResponse;
    let restarted = Arc::new(AtomicBool::new(false));
    let restarted_l = restarted.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let restarted = restarted_l.clone();
                async move {
                    let goes_away = matches!(
                        restart,
                        ComponentRestart::AnswersThenGoesAway | ComponentRestart::DropsAndGoesAway
                    );
                    if goes_away && restarted.load(Ordering::SeqCst) {
                        panic!("simulated server process restart: connection dropped");
                    }
                    if matches!(restart, ComponentRestart::StatusFailsUntilRestart)
                        && !restarted.load(Ordering::SeqCst)
                        && req.method() == axum::http::Method::GET
                        && req.uri().path().ends_with("/status")
                    {
                        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                    if req.method() == axum::http::Method::PUT
                        && req.uri().path().starts_with("/vehicle/v1/components/")
                        && req.uri().path().ends_with("/status/restart")
                    {
                        restarted.store(true, Ordering::SeqCst);
                        if matches!(restart, ComponentRestart::DropsAndGoesAway) {
                            panic!("simulated mid-request server restart: connection dropped");
                        }
                        return axum::Json(serde_json::json!({
                            "status": "completed",
                            "reset_type": "hard",
                        }))
                        .into_response();
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), restarted, handle)
}

/// A committed singleshot `hsm` declaring `local` on server A, which plays the
/// component restart per `restart`; the same component answers ready on server B
/// (another 127.0.0.1 port) with the SAME node boot id and the SAME heartbeat
/// boot id — the node did not reboot and the component shows no fresh lifetime.
#[cfg(feature = "dialect-legacy")]
async fn component_restart_bouncing_the_server(
    restart: ComponentRestart,
) -> (String, String, Arc<AtomicBool>) {
    let node_boot = Arc::new(AtomicU32::new(1));
    let hsm_a = Arc::new(TestBackend::new("hsm").with_node_boot(node_boot.clone()));
    hsm_a.set_update_mode(false, "local");
    let mut a: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    a.insert("hsm".into(), hsm_a);
    let (url_a, restarted, _ha) = serve_component_restart(a, restart).await;
    let mut b: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    b.insert(
        "hsm".into(),
        Arc::new(TestBackend::new("hsm").with_node_boot(node_boot)),
    );
    let (url_b, _hb) = serve(b).await;
    (url_a, url_b, restarted)
}

/// The engine with a SHORT local-reset budget (see `engine_with_reset_budget`).
#[cfg(feature = "dialect-legacy")]
fn engine_with_local_reset_budget(server_url: &str, local_reset_secs: u64) -> FlashEngine {
    FlashEngine::new(
        server_url.to_string(),
        Arc::new(NoAuth),
        dummy_trust_anchor(),
        EngineTimeouts {
            local_reset_secs,
            ecu_reset_activation_secs: 300,
        },
        false,
        None,
    )
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_restart_that_bounces_the_server_to_another_base_is_witnessed() {
    // Field bug on target hardware: an old server answers the hsm component restart by
    // restarting its whole SOVD process, which comes back on https with the same
    // node boot id. The wait kept polling the dead http base until the budget
    // ran out. Server down after the restart + the component ready again on the
    // base the resolver names is the witness.
    let (url_a, url_b, restarted) =
        component_restart_bouncing_the_server(ComponentRestart::AnswersThenGoesAway).await;
    let eng =
        engine_with_local_reset_budget(&url_a, 10).with_base_resolver(Arc::new(MovesOnRestart {
            restarted,
            before: url_a.clone(),
            after: Some(url_b.clone()),
        }));

    let mut ecus = vec![committed_singleshot("hsm", UpdateType::Firmware)];
    eng.reset_all(&mut ecus)
        .await
        .expect("server down→up on the new base is the component restart witness");

    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
    assert_eq!(
        eng.server_url(),
        url_b,
        "the engine must stay on the new base"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_restart_tolerates_the_restart_call_dying_mid_request() {
    // The server process restart can beat the restart response out the door:
    // that is the restart happening, and the witness wait stays the arbiter.
    let (url_a, url_b, restarted) =
        component_restart_bouncing_the_server(ComponentRestart::DropsAndGoesAway).await;
    let eng =
        engine_with_local_reset_budget(&url_a, 10).with_base_resolver(Arc::new(MovesOnRestart {
            restarted,
            before: url_a.clone(),
            after: Some(url_b.clone()),
        }));

    let mut ecus = vec![committed_singleshot("hsm", UpdateType::Firmware)];
    eng.reset_all(&mut ecus)
        .await
        .expect("a dropped restart connection is the restart, not a failure");

    assert!(ecus[0].error.is_none(), "got {:?}", ecus[0].error);
    assert_eq!(eng.server_url(), url_b);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_restart_moving_base_without_a_resolver_fails_the_witness() {
    // Pins that the resolver is what follows the move: without one the dead
    // pre-restart base is polled until the local-reset deadline.
    let (url_a, _url_b, _restarted) =
        component_restart_bouncing_the_server(ComponentRestart::AnswersThenGoesAway).await;
    let eng = engine_with_local_reset_budget(&url_a, 3);

    let mut ecus = vec![committed_singleshot("hsm", UpdateType::Firmware)];
    let err = eng.reset_all(&mut ecus).await;

    assert!(
        matches!(err, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no reboot witness: boot id(s) captured but never rotated and down observed \
                but the node never came back ready"),
        "got {err:?}"
    );
    assert_eq!(eng.server_url(), url_a);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_restart_with_the_server_never_down_is_not_witnessed() {
    // No false witness: the server stays up and the component shows no fresh
    // lifetime, so nothing proves a restart — even with a resolver that would
    // name a ready base, which is only asked once the server was seen down.
    let (url_a, url_b, restarted) =
        component_restart_bouncing_the_server(ComponentRestart::AnswersAndStaysUp).await;
    let eng =
        engine_with_local_reset_budget(&url_a, 3).with_base_resolver(Arc::new(MovesOnRestart {
            restarted,
            before: url_b.clone(),
            after: Some(url_b),
        }));

    let mut ecus = vec![committed_singleshot("hsm", UpdateType::Firmware)];
    let err = eng.reset_all(&mut ecus).await;

    assert!(
        matches!(err, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no reboot witness: boot id(s) captured but never rotated and no down→up \
                transition observed"),
        "got {err:?}"
    );
    assert_eq!(eng.server_url(), url_a);
}

/// A committed singleshot `hsm` declaring `local`, served alone with the
/// component restart played per `restart`. `backend` shapes its `/status`.
#[cfg(feature = "dialect-legacy")]
async fn local_restart_of(
    backend: TestBackend,
    restart: ComponentRestart,
    local_reset_secs: u64,
) -> (Result<(), EngineError>, std::time::Duration) {
    let hsm = Arc::new(backend);
    hsm.set_update_mode(false, "local");
    let mut b: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    b.insert("hsm".into(), hsm);
    let (url, _restarted, _h) = serve_component_restart(b, restart).await;
    let eng = engine_with_local_reset_budget(&url, local_reset_secs);
    let mut ecus = vec![committed_singleshot("hsm", UpdateType::Firmware)];
    let started = std::time::Instant::now();
    let result = eng.reset_all(&mut ecus).await;
    (result, started.elapsed())
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_without_a_lifetime_id_is_proven_by_ready_after_an_answered_restart() {
    // A key store reloads in place: the server stays up, the node boot id is
    // kept, and its status carries no boot id. Restart answered, then `ready`,
    // is the proof — not the local-reset budget running out.
    let (result, elapsed) = local_restart_of(
        TestBackend::new("hsm").without_heartbeat(),
        ComponentRestart::AnswersAndStaysUp,
        30,
    )
    .await;

    result.expect("an answered restart and `ready` prove the restart");
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "waited {elapsed:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_without_a_lifetime_id_never_ready_times_out_naming_it() {
    let (result, _) = local_restart_of(
        TestBackend::new("hsm")
            .without_heartbeat()
            .with_status(EntityStatus::NotReady),
        ComponentRestart::AnswersAndStaysUp,
        3,
    )
    .await;

    assert!(
        matches!(result, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no restart witness: restart accepted, component never reported ready"),
        "got {result:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn component_with_a_lifetime_id_is_not_proven_by_ready() {
    // A guest's heartbeat boot id must rotate: `ready` from the pre-restart
    // instance proves nothing.
    let (result, _) = local_restart_of(
        TestBackend::new("hsm"),
        ComponentRestart::AnswersAndStaysUp,
        3,
    )
    .await;

    assert!(
        matches!(result, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no reboot witness: boot id(s) captured but never rotated and no down→up \
                transition observed"),
        "got {result:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn unreadable_status_before_the_restart_is_not_proven_by_ready() {
    // Status unknown before the restart: nothing says the component has no
    // lifetime id, so `ready` is no proof and the reboot witness alone decides.
    let (result, _) = local_restart_of(
        TestBackend::new("hsm").without_heartbeat(),
        ComponentRestart::StatusFailsUntilRestart,
        3,
    )
    .await;

    assert!(
        matches!(result, Err(EngineError::Timeout { ref operation, .. }) if operation
            == "no reboot witness: node_boot_id absent on the wire and no down→up \
                transition observed"),
        "got {result:?}"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn mixed_reset_group_witnesses_the_non_removal_component() {
    // A group of one Removal + one firmware singleshot: the firmware component is
    // the witness (its readiness proves more than the reboot alone), so the
    // ready-rule still applies. The Removal is listed FIRST on purpose — picking
    // `comps.first()` would witness the removed component instead.
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt = Arc::new(
        TestBackend::new("rt")
            .with_node_boot(node_boot.clone())
            .with_status(EntityStatus::NotReady),
    );
    rt.set_update_mode(false, "requires_ecu_reset");
    let vm1 = Arc::new(TestBackend::new("vm1").with_node_boot(node_boot.clone()));
    vm1.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), rt);
    backends.insert("vm1".into(), vm1);
    let (url, polls, _h) = serve_node_restart(backends, node_boot, Restart::RotatesNonce).await;
    let eng = engine_with_reset_budget(&url, 10);

    let mut ecus = vec![
        committed_singleshot("rt", UpdateType::Removal),
        committed_singleshot("vm1", UpdateType::Firmware),
    ];
    eng.reset_all(&mut ecus)
        .await
        .expect("node reboot witnessed");

    let polled = polls.read().clone();
    assert!(
        polled.iter().all(|c| c == "vm1"),
        "the non-Removal component must be the witness, polled {polled:?}"
    );
    assert!(!polled.is_empty(), "the witness must have been polled");
    assert!(ecus.iter().all(|e| e.error.is_none()), "got {ecus:?}");
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn removal_node_reset_fails_closed_when_the_node_never_reboots() {
    // Fail-closed: dropping the ready-conjunct for a removal must NOT turn the
    // wait into a vacuous pass. The node answers the restart 202 but never
    // reboots (the nonce never rotates) ⇒ the flow still times out.
    let node_boot = Arc::new(AtomicU32::new(1));
    let rt = Arc::new(
        TestBackend::new("rt")
            .with_node_boot(node_boot.clone())
            .with_status(EntityStatus::NotReady),
    );
    rt.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), rt);
    let (url, _polls, _h) = serve_node_restart(backends, node_boot, Restart::NeverReboots).await;
    let eng = engine_with_reset_budget(&url, 3);

    let mut ecus = vec![committed_singleshot("rt", UpdateType::Removal)];
    let err = eng.reset_all(&mut ecus).await;

    assert!(
        matches!(err, Err(EngineError::Timeout { ref operation, .. }) if operation.contains("never rotated")),
        "an unrotated node nonce must fail the removal witness, got {err:?}"
    );
    assert_eq!(ecus[0].state, EcuState::Failed);
}

#[tokio::test]
async fn engine_disable_manifest_is_removal_and_commits_via_execute() {
    // A signed SUIT *disable* manifest (no install/invoke, no payload) must
    // classify as Removal — NOT the Policy no-op — and route through
    // prepare/execute so the device enacts the deactivation, reaching Committed
    // with no trial/verdict (singleshot-irreversible).
    let signing_key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let trust_anchor = signing_key.public_key_bytes();
    let disable_envelope = ImageManifestBuilder::new()
        .component_id(vec!["rt".to_string()])
        .sequence_number(1)
        // Fixed iat (2023-11-14T22:13:20Z) — a constant, not now(), for reproducibility.
        .signing_time(1_700_000_000)
        .build_disable(&signing_key)
        .unwrap();

    // A singleshot executor: on `/v1`, where every execute is orchestrated, only
    // that shape completes without a verdict (a banked one waits for it).
    let backend = Arc::new(TestBackend::new("rt").with_shape("singleshot"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("rt".into(), backend.clone());
    let (url, _h) = serve(backends).await;

    // The engine must trust the manifest's signing key — the dummy anchor the
    // other tests use makes validation fail (opaque-firmware fallback), which
    // would never reach `disable_target()`.
    let eng = FlashEngine::new(
        url,
        Arc::new(NoAuth),
        trust_anchor,
        EngineTimeouts::default(),
        false,
        None,
    );

    let ecus = eng
        .stage_all(&plan(&[("rt", disable_envelope.as_slice())]))
        .await
        .unwrap();
    assert_eq!(ecus.len(), 1);
    assert_eq!(
        ecus[0].update_type,
        UpdateType::Removal,
        "a disable manifest must classify as Removal, not Policy"
    );
    assert_eq!(
        ecus[0].state,
        EcuState::Committed,
        "a singleshot Removal auto-commits — irreversible, no trial/verdict"
    );
    // The Policy no-op path never calls prepare/execute, so the backend's flash
    // lifecycle would stay at its initial `Complete`. Removal drives it forward.
    assert_ne!(
        *backend.flash_state.read(),
        FlashState::Complete,
        "Removal must route through prepare/execute (device enacted the disable), \
         not the Policy no-op"
    );
}

#[tokio::test]
async fn engine_guard_rejects_mixed_rollbackable_and_irreversible() {
    // A banked (rollbackable) component bundled with a singleshot (irreversible)
    // one — a partial rollback would strand the irreversible write. guard rejects.
    let banked = Arc::new(TestBackend::new("vm1"));
    banked.set_update_mode(true, "requires_ecu_reset");
    let singleshot = Arc::new(TestBackend::new("rt"));
    singleshot.set_update_mode(false, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), banked);
    backends.insert("rt".into(), singleshot);
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let err = eng.guard(&plan(&[("vm1", &[0x01]), ("rt", &[0x02])])).await;
    assert!(
        matches!(err, Err(EngineError::MixedUpdateModes { .. })),
        "guard must reject a mixed banked + singleshot plan, got {err:?}"
    );
}

#[tokio::test]
async fn engine_guard_allows_all_rollbackable() {
    let b1 = Arc::new(TestBackend::new("vm1"));
    b1.set_update_mode(true, "local");
    let b2 = Arc::new(TestBackend::new("vm2"));
    b2.set_update_mode(true, "local");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), b1);
    backends.insert("vm2".into(), b2);
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    assert!(eng
        .guard(&plan(&[("vm1", &[0x01]), ("vm2", &[0x02])]))
        .await
        .is_ok());
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_reboot_step_commits_via_node_verdict_not_per_component() {
    // saka's directive: on a node-reboot step the orchestrator must NOT commit
    // each component — the per-component `/updates` session is wiped by the
    // reboot, and the update *session* is the commit unit. `commit_all` under
    // `force_ecu_reset` must issue ONE entity-root node verdict and never touch
    // the per-component commit path (`attach` + `x-update-commit` → `commit_flash`).
    let backend = Arc::new(TestBackend::new("vm1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), backend.clone());

    // Mock = the real sovd-api router + a stub for the node verdict op (the
    // real fan-out lives in vm-mgr; here we only assert the engine targets it).
    let hits = Arc::new(AtomicU32::new(0));
    let hits_route = hits.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node_op = axum::Router::new().route(
        "/vehicle/v1/operations/x-update-commit/executions",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let hits = hits_route.clone();
            async move {
                // The per-verdict op carries only the nonce — no `verdict` word.
                assert!(body.get("verdict").is_none(), "unexpected verdict: {body}");
                assert!(body["nonce"].is_string(), "missing nonce: {body}");
                hits.fetch_add(1, Ordering::SeqCst);
                // A fresh, complete §7.14 execution record — what a real device
                // returns. The engine now validates completed status + freshness +
                // that the expected component (vm1) landed in `committed`.
                let now = chrono::Utc::now().to_rfc3339();
                axum::Json(serde_json::json!({
                    "execution_id": "x-update-commit",
                    "operation_id": "x-update-commit",
                    "status": "completed",
                    "result": { "committed": ["vm1"], "skipped": [] },
                    "started_at": now,
                    "completed_at": now,
                }))
            }
        }),
    );
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).merge(node_op);
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let url = format!("http://127.0.0.1:{port}");

    let eng = FlashEngine::new(
        url,
        Arc::new(NoAuth),
        dummy_trust_anchor(),
        EngineTimeouts::default(),
        false,
        None,
    )
    .with_force_ecu_reset(true);

    // A firmware component already Activated by the (separately exercised)
    // node-reboot reset path.
    let mut ecus = vec![EcuStatus {
        component_id: "vm1".into(),
        gateway_id: None,
        state: EcuState::Activated,
        update_type: UpdateType::Firmware,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: Some("vm1".into()),
    }];

    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "exactly one node-level verdict must be issued"
    );
    assert_eq!(ecus[0].state, EcuState::Committed);
    // The per-component commit path was bypassed — `commit_flash` would have
    // moved the backend to `Committed`; it stays at its construction state.
    assert_eq!(*backend.flash_state.read(), FlashState::Complete);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_reboot_step_rolls_back_via_node_verdict() {
    // The rollback twin of `node_reboot_step_commits_via_node_verdict_not_per_component`:
    // `rollback_all` under `force_ecu_reset` issues ONE `x-update-rollback` (body
    // without a `verdict` word), and the acted-on set is read from `rolled_back` — the
    // key comes from the verdict, not the operation id. Uncorrelated constant-id shape, so
    // the engine adopts it only on an exact `rolled_back` match.
    let backend = Arc::new(TestBackend::new("vm1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), backend.clone());

    let hits = Arc::new(AtomicU32::new(0));
    let hits_route = hits.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node_op = axum::Router::new().route(
        "/vehicle/v1/operations/x-update-rollback/executions",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let hits = hits_route.clone();
            async move {
                assert!(body.get("verdict").is_none(), "unexpected verdict: {body}");
                hits.fetch_add(1, Ordering::SeqCst);
                let now = chrono::Utc::now().to_rfc3339();
                axum::Json(serde_json::json!({
                    "execution_id": "x-update-rollback",
                    "operation_id": "x-update-rollback",
                    "status": "completed",
                    "result": { "rolled_back": ["vm1"], "skipped": [] },
                    "started_at": now,
                    "completed_at": now,
                }))
            }
        }),
    );
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).merge(node_op);
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let eng = force_reset_engine(format!("http://127.0.0.1:{port}"));
    let mut ecus = activated_vm1();
    eng.rollback_all(&mut ecus).await.unwrap();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "exactly one node-level verdict must be issued"
    );
    assert_eq!(ecus[0].state, EcuState::RolledBack);
}

/// One POST a node-verdict chain stub received: the operation id and its body.
#[cfg(feature = "dialect-legacy")]
type NodeVerdictPost = (String, serde_json::Value);

/// Serve the real sovd-api plus node-verdict op stubs for `chain`: every op but the
/// last answers 404 (a host predating it), the last one serves the verdict. The
/// serving stub echoes the nonce flattened at the top level and reports `vm1` under
/// `acted_key`. Returns the base URL + every POST in arrival order.
#[cfg(feature = "dialect-legacy")]
async fn serve_node_verdict_chain(
    chain: &'static [&'static str],
    acted_key: &'static str,
) -> (String, Arc<RwLock<Vec<NodeVerdictPost>>>) {
    let (served, unserved) = chain.split_last().unwrap();
    let refused = unserved
        .iter()
        .map(|&op_id| (op_id, axum::http::StatusCode::NOT_FOUND))
        .collect();
    serve_node_verdict_hops(refused, Some(served), acted_key).await
}

/// Serve the real sovd-api plus node-verdict op stubs: each `refused` op answers its
/// status, then `served` (if any) serves the verdict as in
/// [`serve_node_verdict_chain`]. Returns the base URL + every POST in arrival order.
#[cfg(feature = "dialect-legacy")]
async fn serve_node_verdict_hops(
    refused: Vec<(&'static str, axum::http::StatusCode)>,
    served: Option<&'static str>,
    acted_key: &'static str,
) -> (String, Arc<RwLock<Vec<NodeVerdictPost>>>) {
    use axum::response::IntoResponse;
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), Arc::new(TestBackend::new("vm1")));
    let posts = Arc::new(RwLock::new(Vec::<NodeVerdictPost>::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut node_op = axum::Router::new();
    for (op_id, status) in refused {
        let posts_route = posts.clone();
        node_op = node_op.route(
            &format!("/vehicle/v1/operations/{op_id}/executions"),
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
                let posts = posts_route.clone();
                async move {
                    posts.write().push((op_id.to_string(), body));
                    (status, format!("{op_id} refused")).into_response()
                }
            }),
        );
    }
    let Some(op_id) = served else {
        let app = sovd_api::create_router(sovd_api::AppState::new(backends)).merge(node_op);
        let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        return (format!("http://127.0.0.1:{port}"), posts);
    };
    let posts_route = posts.clone();
    let node_op = node_op.route(
        &format!("/vehicle/v1/operations/{op_id}/executions"),
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let posts = posts_route.clone();
            async move {
                posts.write().push((op_id.to_string(), body.clone()));
                let now = chrono::Utc::now().to_rfc3339();
                let mut result = serde_json::json!({ "skipped": [] });
                result[acted_key] = serde_json::json!(["vm1"]);
                axum::Json(serde_json::json!({
                    "execution_id": format!("{op_id}-1"),
                    "operation_id": op_id,
                    "status": "completed",
                    "result": result,
                    "started_at": now,
                    "completed_at": now,
                    "nonce": body["nonce"],
                }))
            }
        }),
    );
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).merge(node_op);
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), posts)
}

/// The operation ids of `posts`, in arrival order.
#[cfg(feature = "dialect-legacy")]
fn post_ops(posts: &RwLock<Vec<NodeVerdictPost>>) -> Vec<String> {
    posts.read().iter().map(|(op, _)| op.clone()).collect()
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_falls_back_to_x_update_verdict_on_404() {
    // A machine manager before v0.1.19 answers 404 on `x-update-commit`; the
    // node-reboot commit falls back to `x-update-verdict` (verdict word in the body)
    // once and succeeds.
    let (url, posts) =
        serve_node_verdict_chain(&["x-update-commit", "x-update-verdict"], "committed").await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(post_ops(&posts), ["x-update-commit", "x-update-verdict"]);
    let posts = posts.read();
    assert!(
        posts[0].1.get("verdict").is_none(),
        "x-update-commit carries no verdict"
    );
    assert_eq!(posts[1].1["verdict"], "commit");
    assert_eq!(ecus[0].state, EcuState::Committed);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_rollback_falls_back_to_x_update_verdict_on_404() {
    // The rollback twin: 404 on `x-update-rollback` ⇒ one `x-update-verdict` rollback.
    let (url, posts) =
        serve_node_verdict_chain(&["x-update-rollback", "x-update-verdict"], "rolled_back").await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.rollback_all(&mut ecus).await.unwrap();

    assert_eq!(post_ops(&posts), ["x-update-rollback", "x-update-verdict"]);
    let posts = posts.read();
    assert!(
        posts[0].1.get("verdict").is_none(),
        "x-update-rollback carries no verdict"
    );
    assert_eq!(posts[1].1["verdict"], "rollback");
    assert_eq!(ecus[0].state, EcuState::RolledBack);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_falls_back_to_x_ota_commit_trials_on_404() {
    // A host predating the x-update aliases answers 404 on `x-update-commit` and on
    // `x-update-verdict`; the node-reboot commit falls back to `x-ota-commit-trials`
    // once and succeeds.
    let (url, posts) = serve_node_verdict_chain(
        &["x-update-commit", "x-update-verdict", "x-ota-commit-trials"],
        "committed",
    )
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(
        post_ops(&posts),
        ["x-update-commit", "x-update-verdict", "x-ota-commit-trials"],
        "exactly one legacy commit-trials POST, after both x-update ops"
    );
    assert_eq!(ecus[0].state, EcuState::Committed);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_falls_back_to_x_ota_rollback_trials_on_404() {
    // The rollback twin: 404 on `x-update-rollback` and `x-update-verdict` ⇒ one
    // `x-ota-rollback-trials`.
    let (url, posts) = serve_node_verdict_chain(
        &[
            "x-update-rollback",
            "x-update-verdict",
            "x-ota-rollback-trials",
        ],
        "rolled_back",
    )
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.rollback_all(&mut ecus).await.unwrap();

    assert_eq!(
        post_ops(&posts),
        [
            "x-update-rollback",
            "x-update-verdict",
            "x-ota-rollback-trials"
        ],
        "exactly one legacy rollback-trials POST, after both x-update ops"
    );
    assert_eq!(ecus[0].state, EcuState::RolledBack);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_falls_back_to_x_update_verdict_on_401() {
    // A server predating `x-update-commit` scopes its path as `operations:execute`,
    // which the delegate certificate does not grant: 401 before any 404. The commit
    // falls back to `x-update-verdict` and succeeds.
    let (url, posts) = serve_node_verdict_hops(
        vec![("x-update-commit", axum::http::StatusCode::UNAUTHORIZED)],
        Some("x-update-verdict"),
        "committed",
    )
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(post_ops(&posts), ["x-update-commit", "x-update-verdict"]);
    assert_eq!(posts.read()[1].1["verdict"], "commit");
    assert_eq!(ecus[0].state, EcuState::Committed);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_rollback_falls_back_to_x_update_verdict_on_403() {
    // The 403 flavour of the same refusal on `x-update-rollback`.
    let (url, posts) = serve_node_verdict_hops(
        vec![("x-update-rollback", axum::http::StatusCode::FORBIDDEN)],
        Some("x-update-verdict"),
        "rolled_back",
    )
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.rollback_all(&mut ecus).await.unwrap();

    assert_eq!(post_ops(&posts), ["x-update-rollback", "x-update-verdict"]);
    assert_eq!(posts.read()[1].1["verdict"], "rollback");
    assert_eq!(ecus[0].state, EcuState::RolledBack);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_fails_when_every_op_is_refused() {
    // A genuine auth failure: every op answers 401. The walk ends at the last op and
    // the call fails with its error — no endless walk, no silent success.
    let (url, posts) = serve_node_verdict_hops(
        vec![
            ("x-update-commit", axum::http::StatusCode::UNAUTHORIZED),
            ("x-update-verdict", axum::http::StatusCode::UNAUTHORIZED),
            ("x-ota-commit-trials", axum::http::StatusCode::UNAUTHORIZED),
        ],
        None,
        "committed",
    )
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    let err = eng.commit_all(&mut ecus).await.unwrap_err();

    let EngineError::FlashFailed { message, .. } = &err else {
        panic!("got {err:?}");
    };
    assert!(
        message.contains("x-ota-commit-trials") && message.contains("401"),
        "error names the last op and its status: {message}"
    );
    assert_eq!(
        post_ops(&posts),
        ["x-update-commit", "x-update-verdict", "x-ota-commit-trials"],
        "each op tried exactly once"
    );
    assert_ne!(ecus[0].state, EcuState::Committed);
}

/// Build a node-verdict mock whose commit handler echoes a nonce chosen by
/// `echo_for(attempt_index, sent_nonce)` and counts hits — for the replay-retry
/// tests. Returns the base URL + the hit counter.
#[cfg(feature = "dialect-legacy")]
async fn serve_nonce_echo_verdict(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    echo_for: impl Fn(u32, String) -> String + Clone + Send + Sync + 'static,
) -> (String, Arc<AtomicU32>) {
    let hits = Arc::new(AtomicU32::new(0));
    let hits_route = hits.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let node_op = axum::Router::new().route(
        "/vehicle/v1/operations/x-update-commit/executions",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let hits = hits_route.clone();
            let echo_for = echo_for.clone();
            async move {
                assert!(body.get("verdict").is_none(), "unexpected verdict: {body}");
                let n = hits.fetch_add(1, Ordering::SeqCst);
                let sent = body
                    .get("nonce")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                // A fresh, complete §7.14 record; the echoed nonce is what varies.
                let now = chrono::Utc::now().to_rfc3339();
                axum::Json(serde_json::json!({
                    "execution_id": format!("exec-{n}"),
                    "operation_id": "x-update-commit",
                    "status": "completed",
                    "result": { "committed": ["vm1"], "skipped": [] },
                    "started_at": now,
                    "completed_at": now,
                    "nonce": echo_for(n, sent),
                }))
            }
        }),
    );
    let app = sovd_api::create_router(sovd_api::AppState::new(backends)).merge(node_op);
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), hits)
}

fn force_reset_engine(url: String) -> FlashEngine {
    FlashEngine::new(
        url,
        Arc::new(NoAuth),
        dummy_trust_anchor(),
        EngineTimeouts::default(),
        false,
        None,
    )
    .with_force_ecu_reset(true)
}

fn activated_vm1() -> Vec<EcuStatus> {
    vec![EcuStatus {
        component_id: "vm1".into(),
        gateway_id: None,
        state: EcuState::Activated,
        update_type: UpdateType::Firmware,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: Some("vm1".into()),
    }]
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_retries_once_on_nonce_mismatch_then_succeeds() {
    // The field bug: a pooled connection answered a verdict POST with a PRIOR
    // execution's record. The engine now sends a fresh uuid4 nonce per POST and, on
    // a mismatched echo (the replay symptom), retries ONCE on a fresh connection.
    // Attempt 0 echoes a WRONG nonce → retry; attempt 1 echoes the sent nonce → ok.
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), Arc::new(TestBackend::new("vm1")));
    let (url, hits) = serve_nonce_echo_verdict(backends, |n, sent| {
        if n == 0 {
            "stale-prior-nonce".to_string()
        } else {
            sent
        }
    })
    .await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "must retry exactly once on the nonce mismatch"
    );
    assert_eq!(ecus[0].state, EcuState::Committed);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn node_verdict_fails_after_one_retry_on_persistent_replay() {
    // A persistent replay (every response echoes a WRONG nonce) fails after the
    // single retry — the engine never commits on an unverifiable verdict.
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), Arc::new(TestBackend::new("vm1")));
    let (url, hits) =
        serve_nonce_echo_verdict(backends, |_n, _sent| "always-wrong".to_string()).await;

    let eng = force_reset_engine(url);
    let mut ecus = activated_vm1();
    let err = eng.commit_all(&mut ecus).await.unwrap_err();

    assert!(
        matches!(err, EngineError::FlashFailed { .. }),
        "got {err:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "one initial POST + exactly one retry, then fail"
    );
    assert_ne!(
        ecus[0].state,
        EcuState::Committed,
        "must not commit on an unverifiable verdict"
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn commit_trials_does_not_clear_owed_reboot_gate_reflash_refused_cleanly() {
    // Field scenario: campaign 1 flashes "host" (banked, requires_ecu_reset) and
    // commits its trial via the node-verdict path (x-update-commit). Commit
    // makes the trial PERMANENT, but — mirroring the real device — does NOT clear
    // the node's owed-activation-reboot gate: that gate arms at `execute`
    // (staging-time; see
    // `serve_owed_reboot_gate`) and
    // only an actual reboot clears it. This test never calls `reset_all` — no
    // reboot happens anywhere in it — so campaign 2's IMMEDIATE re-flash of the
    // same node must still find the gate armed and be refused 409. The engine must
    // fail cleanly (FlashFailed), fire no rollback remedy, never reset the device
    // itself, and its stage_all abort-unwind must behave on the refusal.
    use axum::response::IntoResponse;

    let backend = Arc::new(TestBackend::new("host"));
    backend.set_update_mode(true, "requires_ecu_reset");
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("host".into(), backend.clone());

    // Node-verdict stub for x-update-commit — same uncorrelated-but-exact-
    // content-match shape as `node_reboot_step_commits_via_node_verdict_not_per_component`.
    let commit_hits = Arc::new(AtomicU32::new(0));
    let commit_hits_route = commit_hits.clone();
    let node_op = axum::Router::new().route(
        "/vehicle/v1/operations/x-update-commit/executions",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let commit_hits = commit_hits_route.clone();
            async move {
                assert!(body.get("verdict").is_none(), "unexpected verdict: {body}");
                commit_hits.fetch_add(1, Ordering::SeqCst);
                let now = chrono::Utc::now().to_rfc3339();
                axum::Json(serde_json::json!({
                    "execution_id": "x-update-commit",
                    "operation_id": "x-update-commit",
                    "status": "completed",
                    "result": { "committed": ["host"], "skipped": [] },
                    "started_at": now,
                    "completed_at": now,
                }))
            }
        }),
    );

    // The device's owed-reboot gate — same middleware pattern (and exact 409 wire
    // text) as `serve_owed_reboot_gate`:
    // armed once host's `execute` lands; while armed, any new `/updates` open is
    // refused. Also counts any rollback-shaped request (force-rollback, or the
    // per-component spec rollback) — must stay at 0 through campaign 2.
    let armed = Arc::new(AtomicBool::new(false));
    let opens = Arc::new(RwLock::new(Vec::<String>::new()));
    let rollback_hits = Arc::new(AtomicU32::new(0));
    let (armed_l, opens_l, rollback_hits_l) = (armed.clone(), opens.clone(), rollback_hits.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = sovd_api::create_router(sovd_api::AppState::new(backends))
        .merge(node_op)
        .layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (armed, opens, rollback_hits) =
                    (armed_l.clone(), opens_l.clone(), rollback_hits_l.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    // Campaign 1 commits via the node POST, so any rollback-shaped
                    // path here (`…/x-update-rollback`, force-rollback) is a remedy.
                    if path.contains("rollback") {
                        rollback_hits.fetch_add(1, Ordering::SeqCst);
                    }
                    let is_open = method == axum::http::Method::POST && path.ends_with("/updates");
                    if is_open {
                        if armed.load(Ordering::SeqCst) {
                            // The device gate: no new flash while a reboot is owed.
                            // Only a reboot clears this — commit-trials does NOT.
                            return (
                                axum::http::StatusCode::CONFLICT,
                                "node owes an activation reboot for [\"host\"] — reboot or \
                                 roll back before starting a new flash",
                            )
                                .into_response();
                        }
                        if let Some(id) = path
                            .strip_prefix("/vehicle/v1/components/")
                            .and_then(|s| s.strip_suffix("/updates"))
                        {
                            opens.write().push(id.to_string());
                        }
                    }
                    let resp = next.run(req).await;
                    if path.starts_with("/vehicle/v1/components/host/updates/")
                        && path.ends_with("/execute")
                    {
                        armed.store(true, Ordering::SeqCst);
                    }
                    resp
                }
            },
        ));
    let _h = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let url = format!("http://127.0.0.1:{port}");
    let eng = force_reset_engine(url);

    // --- Campaign 1: stage host (arms the gate at execute), then commit via the
    // node-verdict path. No `reset_all` call anywhere in this test — campaign 1's
    // activation is set directly on the status (as
    // `node_reboot_step_commits_via_node_verdict_not_per_component` also does), so
    // `commit_all`'s node path has an Activated component to commit WITHOUT the
    // engine ever issuing a real device reboot. That isolates exactly the
    // distinction under test: commit succeeding is not the same as a reboot.
    let mut ecus = eng
        .stage_all(&plan(&[("host", &[0x01])]))
        .await
        .expect("campaign 1 staging succeeds — the gate isn't armed yet");
    assert_eq!(ecus[0].state, EcuState::Staged);
    assert!(
        armed.load(Ordering::SeqCst),
        "host's execute must arm the owed-reboot gate"
    );

    ecus[0].state = EcuState::Activated;
    eng.commit_all(&mut ecus)
        .await
        .expect("commit-trials succeeds");
    assert_eq!(ecus[0].state, EcuState::Committed);
    assert_eq!(
        commit_hits.load(Ordering::SeqCst),
        1,
        "commit-trials must have been issued exactly once"
    );
    let reset_count_after_c1 = backend.reset_count();
    assert_eq!(
        reset_count_after_c1, 0,
        "no reboot occurs anywhere in this test, campaign 1 included"
    );

    // --- Campaign 2: an IMMEDIATE re-flash of the same node, no reboot in between.
    let err = eng
        .stage_all(&plan(&[("host", &[0x02])]))
        .await
        .expect_err("commit does not clear the owed-reboot gate — the reopen must be refused");

    // (a) A clean FlashFailed outcome for the right component — not a hang, not a
    // misrouted success.
    assert!(
        matches!(&err, EngineError::FlashFailed { component, .. } if component.as_str() == "host"),
        "expected FlashFailed for host, got {err:?}"
    );
    let msg = err.to_string();
    // (e) The owed-reboot refusal text, NOT the trial-recovery text — the
    // "trial mode" special case (ecu.rs open_update_or_rollback_pending) must not
    // trigger on this message.
    assert!(
        msg.contains("owes an activation reboot"),
        "must surface the owed-reboot refusal, got: {msg}"
    );
    assert!(
        !msg.contains("trial mode"),
        "must NOT be misclassified as the trial-recovery path, got: {msg}"
    );

    // (b) No rollback of any kind was issued by the engine.
    assert_eq!(
        rollback_hits.load(Ordering::SeqCst),
        0,
        "the engine must not fire any rollback/force-rollback remedy"
    );
    // (d) Nothing from campaign 2 ever reached a successful open — the recorded
    // open order stops at campaign 1's single entry, proving stage_all's abort
    // unwind had nothing staged from campaign 2 to roll back (consistent with the
    // 0 rollback calls above).
    assert_eq!(
        *opens.read(),
        vec!["host".to_string()],
        "campaign 2's open must be refused before it is ever recorded as opened"
    );

    // (c) The device itself was never reset/rebooted, in either campaign.
    assert_eq!(
        backend.reset_count(),
        reset_count_after_c1,
        "the engine must not reset the device itself on this refusal"
    );
}

// =============================================================================
// run_campaign — the shared multi-step loop (health-gate + per-step commit/abort)
// =============================================================================

fn job(id: &str, env: &[u8]) -> FlashJob {
    FlashJob {
        component_id: id.to_string(),
        gateway_id: None,
        envelope: env.to_vec(),
        payloads: vec![],
    }
}

fn status(id: &str, state: EcuState) -> EcuStatus {
    EcuStatus {
        component_id: id.to_string(),
        gateway_id: None,
        state,
        update_type: UpdateType::Firmware,
        active_version: None,
        previous_version: None,
        error: None,
        update_id: None,
    }
}

#[tokio::test]
async fn cameup_is_healthy_only_when_all_came_up() {
    // Every component Activated/Committed → healthy.
    assert!(CameUp
        .is_healthy(&[
            status("a", EcuState::Activated),
            status("b", EcuState::Committed),
        ])
        .await
        .unwrap());
    // Any component Failed → unhealthy.
    assert!(!CameUp
        .is_healthy(&[
            status("a", EcuState::Activated),
            status("b", EcuState::Failed),
        ])
        .await
        .unwrap());
    // A component that never came up (still Staged) → unhealthy.
    assert!(!CameUp
        .is_healthy(&[status("a", EcuState::Staged)])
        .await
        .unwrap());
    // Empty set → NOT healthy (nothing came up is no baseline to commit).
    assert!(!CameUp.is_healthy(&[]).await.unwrap());
}

/// A gate that always reports unhealthy — drives the abort/rollback path.
#[cfg(feature = "dialect-legacy")]
struct Unhealthy;
#[cfg(feature = "dialect-legacy")]
#[async_trait]
impl HealthCheck for Unhealthy {
    async fn is_healthy(&self, _ecus: &[EcuStatus]) -> Result<bool, EngineError> {
        Ok(false)
    }
}

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn run_campaign_commits_each_healthy_step() {
    let b1 = Arc::new(TestBackend::new("ecu1"));
    let b2 = Arc::new(TestBackend::new("ecu2"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), b1.clone());
    backends.insert("ecu2".into(), b2.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    // Two ordered steps; each healthy → committed, so the next builds on a
    // committed baseline. (force=false: the per-component path; banked coalescing
    // is exercised on the rig.)
    let steps = vec![
        CampaignStep {
            jobs: vec![job("ecu1", &[0x01])],
            force_ecu_reset: false,
        },
        CampaignStep {
            jobs: vec![job("ecu2", &[0x02])],
            force_ecu_reset: false,
        },
    ];
    let report = eng.run_campaign(steps, &CameUp, false).await.unwrap();
    assert_eq!(report.ecus.len(), 2);
    assert!(report.ecus.iter().all(|e| e.state == EcuState::Committed));
    assert_eq!(*b1.flash_state.read(), FlashState::Committed);
    assert_eq!(*b2.flash_state.read(), FlashState::Committed);
}

#[tokio::test]
async fn run_campaign_no_commit_leaves_the_trial() {
    let b1 = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), b1.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let steps = vec![CampaignStep {
        jobs: vec![job("ecu1", &[0x01])],
        force_ecu_reset: false,
    }];
    let report = eng.run_campaign(steps, &CameUp, true).await.unwrap();
    // Healthy but no_commit → left in trial (Activated), not committed.
    assert!(report.ecus.iter().all(|e| e.state == EcuState::Activated));
    assert_ne!(*b1.flash_state.read(), FlashState::Committed);
}

// The legacy tree's per-component verdict; on `/v1` see the verdict section.
#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn run_campaign_unhealthy_step_rolls_back_and_aborts() {
    let b1 = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), b1.clone());
    let (url, _h) = serve(backends).await;
    let eng = engine(&url);

    let steps = vec![CampaignStep {
        jobs: vec![job("ecu1", &[0x01])],
        force_ecu_reset: false,
    }];
    let err = eng
        .run_campaign(steps, &Unhealthy, false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::CampaignAborted { step: 0, .. }),
        "expected CampaignAborted at step 0, got {err:?}"
    );
    // The step's trial was rolled back — never left committed on a bad baseline.
    assert_eq!(*b1.flash_state.read(), FlashState::RolledBack);
}

// =============================================================================
// SOVD dialects — every request on the engine's tree, no fallback across trees
// =============================================================================

/// Serve the real sovd-api for `backends` — as node `hpc` (members only in the
/// node form on `/v1`) when `node` — with the embedder's root-form `routes`
/// merged in, logging every request as `"METHOD path"`. With
/// `refuse_first_open`, the first `/updates` open is refused "in trial mode"
/// and `x-ota-force-rollback` answers 204 (the trial-recovery wire). A PUT whose
/// path ends with `fail_put` answers 500.
async fn serve_logged(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    node: bool,
    routes: axum::Router,
    refuse_first_open: bool,
    fail_put: Option<&'static str>,
) -> (String, Arc<RwLock<Vec<String>>>) {
    serve_logged_with(backends, node, |_| routes, refuse_first_open, fail_put).await
}

/// [`serve_logged`] with the embedder's routes built on the served state.
async fn serve_logged_with(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    node: bool,
    routes: impl FnOnce(&sovd_api::AppState) -> axum::Router,
    refuse_first_open: bool,
    fail_put: Option<&'static str>,
) -> (String, Arc<RwLock<Vec<String>>>) {
    use axum::response::IntoResponse;
    let mut state = sovd_api::AppState::new(backends);
    if node {
        state = state
            .with_node(sovd_api::NodeTopology::new("hpc", "test node"))
            .unwrap();
    }
    let router = sovd_api::create_router(state.clone()).merge(routes(&state));
    let log = Arc::new(RwLock::new(Vec::<String>::new()));
    let opens = Arc::new(AtomicU32::new(0));
    let log_l = log.clone();
    let app = sovd_api::with_node_topology(router, &state).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let (log, opens) = (log_l.clone(), opens.clone());
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                log.write().push(format!("{method} {path}"));
                if method == axum::http::Method::PUT && fail_put.is_some_and(|s| path.ends_with(s))
                {
                    return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "failed")
                        .into_response();
                }
                if refuse_first_open {
                    if method == axum::http::Method::PUT && path.ends_with("/x-ota-force-rollback")
                    {
                        return axum::http::StatusCode::NO_CONTENT.into_response();
                    }
                    if method == axum::http::Method::POST
                        && path.ends_with("/updates")
                        && opens.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        return (
                            axum::http::StatusCode::CONFLICT,
                            "start_flash refused: bank set is in trial mode",
                        )
                            .into_response();
                    }
                }
                next.run(req).await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), log)
}

/// One `vm1` backend.
fn vm1_backend() -> HashMap<String, Arc<dyn DiagnosticBackend>> {
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("vm1".into(), Arc::new(TestBackend::new("vm1")));
    backends
}

/// The logged requests whose line contains `needle`.
fn logged(log: &RwLock<Vec<String>>, needle: &str) -> Vec<String> {
    log.read()
        .iter()
        .filter(|l| l.contains(needle))
        .cloned()
        .collect()
}

/// Every logged request is on `/v1`: the discovery listing, or the node form
/// under `/v1/components/{node}` when `node` is set (never a flat or root form,
/// never the legacy tree).
#[cfg(feature = "dialect-v1")]
fn assert_v1_only(log: &RwLock<Vec<String>>, node: Option<&str>) {
    for line in log.read().iter() {
        let path = line.split_once(' ').unwrap().1;
        let ok = match node {
            Some(node) => {
                path == "/v1/components" || path.starts_with(&format!("/v1/components/{node}/"))
            }
            None => path.starts_with("/v1/"),
        };
        assert!(ok, "request off the engine's tree: {line}");
    }
}

/// A node `x-update-state` route at `path` answering a confirmed trial of `vm1`,
/// wrapped as a `/v1` `ReadValue` when `read_value`.
fn trial_state_route(path: &str, read_value: bool) -> axum::Router {
    let state = serde_json::json!({ "phase": "Trial", "components": ["vm1"] });
    let body = if read_value {
        serde_json::json!({ "id": "x-update-state", "data": state })
    } else {
        state
    };
    axum::Router::new().route(
        path,
        axum::routing::get(move || async move { axum::Json(body) }),
    )
}

/// Stage `vm1` on `dialect` against a device whose first open is refused "in
/// trial mode" and that serves `routes`; the result and the request log.
async fn trial_recovery_on(
    dialect: Dialect,
    node: bool,
    routes: axum::Router,
) -> (
    Result<Vec<EcuStatus>, EngineError>,
    Arc<RwLock<Vec<String>>>,
) {
    let (url, log) = serve_logged(vm1_backend(), node, routes, true, None).await;
    let result = engine(&url)
        .with_dialect(dialect)
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await;
    (result, log)
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_update_state_is_read_in_the_node_form_and_unwrapped() {
    // On a node server the probe is `{node}/data/x-update-state`, answered as a
    // `ReadValue`: its `data` is the state, which confirms the trial.
    let (result, log) = trial_recovery_on(
        Dialect::V1,
        true,
        trial_state_route("/v1/data/x-update-state", true).merge(verdict_routes(&[(
            "/v1/operations/x-update-rollback/executions",
            None,
        )])),
    )
    .await;
    let statuses = result.expect("confirmed in-trial ⇒ rollback + reopen succeeds");
    assert_ne!(statuses[0].state, EcuState::Failed, "{statuses:?}");
    assert_eq!(
        logged(&log, "update-state"),
        ["GET /v1/components/hpc/data/x-update-state"]
    );
    assert!(logged(&log, "x-ota-force-rollback").is_empty());
    assert_eq!(
        logged(
            &log,
            "POST /v1/components/hpc/operations/x-update-rollback/executions"
        )
        .len(),
        1
    );
    assert_v1_only(&log, Some("hpc"));
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_flat_update_state_is_read_at_the_root_and_unwrapped() {
    let (result, log) = trial_recovery_on(
        Dialect::V1,
        false,
        trial_state_route("/v1/data/x-update-state", true).merge(verdict_routes(&[(
            "/v1/operations/x-update-rollback/executions",
            None,
        )])),
    )
    .await;
    let statuses = result.expect("confirmed in-trial ⇒ rollback + reopen succeeds");
    assert_ne!(statuses[0].state, EcuState::Failed, "{statuses:?}");
    assert_eq!(
        logged(&log, "update-state"),
        ["GET /v1/data/x-update-state"]
    );
    assert!(logged(&log, "x-ota-force-rollback").is_empty());
    assert_eq!(
        logged(&log, "POST /v1/operations/x-update-rollback/executions").len(),
        1
    );
    assert_v1_only(&log, None);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_update_state_404_does_not_fall_back_to_x_ota_update_state() {
    // Only the x-ota name is served: on `/v1` the 404 is the answer — one probe,
    // no rollback, the refusal surfaced.
    let (result, log) = trial_recovery_on(
        Dialect::V1,
        false,
        trial_state_route("/v1/data/x-ota-update-state", true),
    )
    .await;
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("x-update-state: HTTP 404") && msg.contains("not auto-rolling back"),
        "{msg}"
    );
    assert_eq!(
        logged(&log, "update-state"),
        ["GET /v1/data/x-update-state"]
    );
    assert!(logged(&log, "x-ota-force-rollback").is_empty());
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn legacy_update_state_404_falls_back_to_x_ota_update_state() {
    // The legacy half: the bare state at the root, and the old-server fallback.
    let (result, log) = trial_recovery_on(
        Dialect::Legacy,
        false,
        trial_state_route("/vehicle/v1/data/x-ota-update-state", false),
    )
    .await;
    let statuses = result.expect("legacy-confirmed in-trial ⇒ rollback + reopen succeeds");
    assert_ne!(statuses[0].state, EcuState::Failed, "{statuses:?}");
    assert_eq!(
        logged(&log, "update-state"),
        [
            "GET /vehicle/v1/data/x-update-state",
            "GET /vehicle/v1/data/x-ota-update-state"
        ]
    );
    assert_eq!(logged(&log, "x-ota-force-rollback").len(), 1);
}

/// Stage a `vm1` whose `prepare` fails after the open, on `dialect`: the request
/// log (the failure aborts the session with a DELETE).
async fn aborted_staging_on(dialect: Dialect, node: bool) -> Arc<RwLock<Vec<String>>> {
    let (url, log) = serve_logged(
        vm1_backend(),
        node,
        axum::Router::new(),
        false,
        Some("/prepare"),
    )
    .await;
    let result = engine(&url)
        .with_dialect(dialect)
        .stage_all(&plan(&[("vm1", &[0xDE, 0xAD])]))
        .await;
    assert!(result.is_err(), "staging must fail");
    log
}

/// The one DELETE of `log`, checked to address an update under `member`.
fn the_abort(log: &RwLock<Vec<String>>, member: &str) {
    let deletes = logged(log, "DELETE ");
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    let prefix = format!("DELETE {member}/updates/");
    assert!(
        deletes[0].starts_with(&prefix) && deletes[0].len() > prefix.len(),
        "{deletes:?} is not under {member}"
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_abort_deletes_the_update_in_the_member_form() {
    let log = aborted_staging_on(Dialect::V1, true).await;
    the_abort(&log, "/v1/components/hpc/subcomponents/vm1");
    assert_v1_only(&log, Some("hpc"));
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_flat_abort_deletes_the_update_in_the_flat_form() {
    let log = aborted_staging_on(Dialect::V1, false).await;
    the_abort(&log, "/v1/components/vm1");
    assert_v1_only(&log, None);
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn legacy_abort_deletes_the_update_on_the_legacy_tree() {
    let log = aborted_staging_on(Dialect::Legacy, false).await;
    the_abort(&log, "/vehicle/v1/components/vm1");
}

// --- one step's sequence: transfer every job, then arm ---------------------

/// The dialects this build speaks.
fn dialects() -> Vec<Dialect> {
    vec![
        #[cfg(feature = "dialect-legacy")]
        Dialect::Legacy,
        #[cfg(feature = "dialect-v1")]
        Dialect::V1,
    ]
}

/// The lifecycle requests of `log` as `"verb component"` — `register`,
/// `upload`, `prepare`, `execute`, `abort` (DELETE) and every verdict by its
/// last path segment; reads (GET) left out.
fn step_calls(log: &RwLock<Vec<String>>) -> Vec<String> {
    log.read()
        .iter()
        .filter(|l| !l.starts_with("GET "))
        .map(|l| {
            let (method, path) = l.split_once(' ').unwrap();
            let comp = path.split("/updates").next().unwrap();
            let comp = comp.rsplit('/').next().unwrap();
            let verb = if method == "POST" && path.ends_with("/updates") {
                "register"
            } else if path.contains("/bulk-data/") || path.ends_with("/bulk-data") {
                "upload"
            } else if method == "DELETE" {
                "abort"
            } else {
                path.rsplit('/').next().unwrap()
            };
            format!("{verb} {comp}")
        })
        .collect()
}

/// Stage one step of `ecu1`, `ecu2`, `ecu3` on `dialect`, a PUT ending with
/// `fail_put` answering 500; the result, the request log and the backends.
async fn three_job_step_on(
    dialect: Dialect,
    fail_put: Option<&'static str>,
) -> (
    Result<Vec<EcuStatus>, EngineError>,
    Arc<RwLock<Vec<String>>>,
    Vec<Arc<TestBackend>>,
) {
    let ecus: Vec<Arc<TestBackend>> = ["ecu1", "ecu2", "ecu3"]
        .iter()
        .map(|id| Arc::new(TestBackend::new(id)))
        .collect();
    let backends: HashMap<String, Arc<dyn DiagnosticBackend>> = ecus
        .iter()
        .map(|b| {
            let backend: Arc<dyn DiagnosticBackend> = b.clone();
            (b.info.id.clone(), backend)
        })
        .collect();
    let (url, log) = serve_logged(backends, false, axum::Router::new(), false, fail_put).await;
    let result = engine(&url)
        .with_dialect(dialect)
        .stage_all(&plan(&[
            ("ecu1", &[0x01]),
            ("ecu2", &[0x02]),
            ("ecu3", &[0x03]),
        ]))
        .await;
    (result, log, ecus)
}

#[tokio::test]
async fn step_prepares_every_job_before_it_executes_any() {
    // The device protocol's orchestrator sequence: register, upload and prepare
    // each component (each prepare waited out to completed), only then execute
    // each — so no registration or upload ever follows an arm.
    for dialect in dialects() {
        let (result, log, _) = three_job_step_on(dialect, None).await;
        let statuses = result.unwrap_or_else(|e| panic!("{dialect:?}: {e}"));
        assert!(
            statuses.iter().all(|e| e.state == EcuState::Staged),
            "{dialect:?}: {statuses:?}"
        );
        assert_eq!(
            step_calls(&log),
            [
                "register ecu1",
                "upload ecu1",
                "prepare ecu1",
                "register ecu2",
                "upload ecu2",
                "prepare ecu2",
                "register ecu3",
                "upload ecu3",
                "prepare ecu3",
                "execute ecu1",
                "execute ecu2",
                "execute ecu3",
            ],
            "{dialect:?}"
        );
    }
}

#[tokio::test]
async fn step_transfer_failure_aborts_what_it_registered_and_arms_nothing() {
    // ecu2's prepare fails: ecu2's own update is aborted as before, ecu1's
    // (prepared, never executed) is aborted too; no execute, no rollback, no
    // verdict was ever sent, and ecu3 was never registered.
    for dialect in dialects() {
        let (result, log, ecus) =
            three_job_step_on(dialect, Some("/ecu2/updates/ecu2/prepare")).await;
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("ecu2"), "{dialect:?}: {msg}");
        assert_eq!(
            step_calls(&log),
            [
                "register ecu1",
                "upload ecu1",
                "prepare ecu1",
                "register ecu2",
                "upload ecu2",
                "prepare ecu2",
                "abort ecu2",
                "abort ecu1",
            ],
            "{dialect:?}"
        );
        // Never finalized (no execute), never rolled back.
        assert_eq!(
            *ecus[0].flash_state.read(),
            FlashState::AwaitingActivation,
            "{dialect:?}"
        );
    }
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn step_execute_failure_rolls_back_the_executed_and_aborts_the_rest() {
    // All three prepared; ecu2's execute fails: ecu1 (executed) is rolled back
    // through the existing path, ecu2 is aborted as before, ecu3 is aborted
    // without an execute. (`/v1` rolls back by the node operation: see
    // `v1_execute_failure_*`.)
    for dialect in [Dialect::Legacy] {
        let (result, log, ecus) =
            three_job_step_on(dialect, Some("/ecu2/updates/ecu2/execute")).await;
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("ecu2"), "{dialect:?}: {msg}");
        assert_eq!(
            step_calls(&log),
            [
                "register ecu1",
                "upload ecu1",
                "prepare ecu1",
                "register ecu2",
                "upload ecu2",
                "prepare ecu2",
                "register ecu3",
                "upload ecu3",
                "prepare ecu3",
                "execute ecu1",
                "execute ecu2",
                "abort ecu2",
                "abort ecu3",
                "x-update-rollback ecu1",
            ],
            "{dialect:?}"
        );
        assert_eq!(
            *ecus[0].flash_state.read(),
            FlashState::RolledBack,
            "{dialect:?}"
        );
        assert_eq!(
            *ecus[2].flash_state.read(),
            FlashState::AwaitingActivation,
            "{dialect:?}"
        );
    }
}

/// Node-verdict op stubs at root-form `paths`: each answers `status`, or, for
/// `None`, a completed commit (rollback, on a rollback path) of `vm1` echoing
/// the nonce.
fn verdict_routes(ops: &[(&'static str, Option<axum::http::StatusCode>)]) -> axum::Router {
    use axum::response::IntoResponse;
    let mut router = axum::Router::new();
    for &(path, status) in ops {
        let (op, acted) = if path.contains("x-update-rollback") {
            ("x-update-rollback", "rolled_back")
        } else {
            ("x-update-commit", "committed")
        };
        router = router.route(
            path,
            axum::routing::post(
                move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    if let Some(status) = status {
                        return (status, "refused").into_response();
                    }
                    let mut result = serde_json::json!({ "skipped": [] });
                    result[acted] = serde_json::json!(["vm1"]);
                    axum::Json(serde_json::json!({
                        "execution_id": "exec-1",
                        "operation_id": op,
                        "status": "completed",
                        "result": result,
                        "started_at": chrono::Utc::now().to_rfc3339(),
                        "nonce": body["nonce"],
                    }))
                    .into_response()
                },
            ),
        );
    }
    router
}

/// Commit an activated `vm1` with the node verdict on `dialect`; the result and
/// the logged verdict POSTs.
async fn node_commit_on(
    dialect: Dialect,
    node: bool,
    routes: axum::Router,
) -> (Result<(), EngineError>, Arc<RwLock<Vec<String>>>) {
    let (url, log) = serve_logged(vm1_backend(), node, routes, false, None).await;
    let mut ecus = activated_vm1();
    let result = force_reset_engine(url)
        .with_dialect(dialect)
        .commit_all(&mut ecus)
        .await;
    (result, log)
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_verdict_is_posted_in_the_node_form() {
    let (result, log) = node_commit_on(
        Dialect::V1,
        true,
        verdict_routes(&[("/v1/operations/x-update-commit/executions", None)]),
    )
    .await;
    result.unwrap();
    assert_eq!(
        logged(&log, "POST "),
        ["POST /v1/components/hpc/operations/x-update-commit/executions"]
    );
    assert_v1_only(&log, Some("hpc"));
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_flat_node_verdict_is_posted_at_the_root() {
    let (result, log) = node_commit_on(
        Dialect::V1,
        false,
        verdict_routes(&[("/v1/operations/x-update-commit/executions", None)]),
    )
    .await;
    result.unwrap();
    assert_eq!(
        logged(&log, "POST "),
        ["POST /v1/operations/x-update-commit/executions"]
    );
    assert_v1_only(&log, None);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_verdict_404_does_not_fall_back() {
    // Only the old-server ops are served: on `/v1` the 404 is the error.
    let (result, log) = node_commit_on(
        Dialect::V1,
        true,
        verdict_routes(&[
            ("/v1/operations/x-update-verdict/executions", None),
            ("/v1/operations/x-ota-commit-trials/executions", None),
        ]),
    )
    .await;
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("x-update-commit: HTTP 404"), "{msg}");
    assert_eq!(
        logged(&log, "POST "),
        ["POST /v1/components/hpc/operations/x-update-commit/executions"]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_verdict_401_does_not_fall_back() {
    let (result, log) = node_commit_on(
        Dialect::V1,
        false,
        verdict_routes(&[
            (
                "/v1/operations/x-update-commit/executions",
                Some(axum::http::StatusCode::UNAUTHORIZED),
            ),
            ("/v1/operations/x-update-verdict/executions", None),
        ]),
    )
    .await;
    let msg = result.unwrap_err().to_string();
    assert!(msg.contains("x-update-commit: HTTP 401"), "{msg}");
    assert_eq!(
        logged(&log, "POST "),
        ["POST /v1/operations/x-update-commit/executions"]
    );
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn legacy_node_verdict_404_falls_back() {
    // The legacy half: the root of the legacy tree, and the old-server walk.
    let (result, log) = node_commit_on(
        Dialect::Legacy,
        false,
        verdict_routes(&[("/vehicle/v1/operations/x-update-verdict/executions", None)]),
    )
    .await;
    result.unwrap();
    assert_eq!(
        logged(&log, "POST "),
        [
            "POST /vehicle/v1/operations/x-update-commit/executions",
            "POST /vehicle/v1/operations/x-update-verdict/executions"
        ]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_discovery_failure_fails_the_request_without_falling_back() {
    // A server without `/v1`: discovery fails, and the engine sends nothing else
    // (no legacy request, no flat guess).
    let log = Arc::new(RwLock::new(Vec::<String>::new()));
    let log_l = log.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let log = log_l.clone();
        async move {
            log.write()
                .push(format!("{} {}", req.method(), req.uri().path()));
            axum::http::StatusCode::NOT_FOUND
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut ecus = activated_vm1();
    let err = force_reset_engine(url)
        .with_dialect(Dialect::V1)
        .commit_all(&mut ecus)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("node discovery"), "{err}");
    assert_eq!(*log.read(), ["GET /v1/components"]);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_server_full_flash_end_to_end() {
    // guard → stage → local reset → node commit against the real sovd-api as
    // node `hpc`: every request in the node form, the node discovered once.
    let backend = Arc::new(TestBackend::new("ecu1"));
    let mut backends: HashMap<String, Arc<dyn DiagnosticBackend>> = HashMap::new();
    backends.insert("ecu1".into(), backend.clone());
    let commit = |state: &sovd_api::AppState| {
        axum::Router::new().route(
            "/v1/operations/x-update-commit/executions",
            node_verdict_op(
                state.clone(),
                &["ecu1"],
                "x-update-commit",
                sovd_api::state::Verdict::Commit,
                "committed",
            ),
        )
    };
    let (url, log) = serve_logged_with(backends, true, commit, false, None).await;
    let report = engine(&url)
        .with_dialect(Dialect::V1)
        .run(plan(&[("ecu1", &[0xDE, 0xAD])]))
        .await
        .unwrap();
    assert_eq!(report.ecus[0].state, EcuState::Committed);
    assert_eq!(*backend.flash_state.read(), FlashState::Committed);
    assert_eq!(
        logged(&log, "GET /v1/components/hpc/subcomponents")
            .iter()
            .filter(|l| l.ends_with("/subcomponents"))
            .count(),
        1,
        "the node is discovered once"
    );
    assert_eq!(
        log.read()
            .iter()
            .filter(|l| *l == "GET /v1/components")
            .count(),
        1
    );
    assert!(!logged(&log, "/subcomponents/ecu1/updates").is_empty());
    assert_eq!(
        logged(&log, "x-update-commit"),
        ["POST /v1/components/hpc/operations/x-update-commit/executions"]
    );
    assert_v1_only(&log, Some("hpc"));
}

/// The requests of a Legacy campaign with a trial recovery (step 0) and a staging
/// failure (step 1), consecutive repeats (status polls) collapsed.
#[cfg(feature = "dialect-legacy")]
async fn legacy_campaign_requests() -> Vec<String> {
    let mut backends = vm1_backend();
    backends.insert("ecu1".into(), Arc::new(TestBackend::new("ecu1")));
    backends.insert("ecu2".into(), Arc::new(TestBackend::new("ecu2")));
    let routes = trial_state_route("/vehicle/v1/data/x-update-state", false);
    let fail = Some("/ecu2/updates/ecu2/prepare");
    let (url, log) = serve_logged(backends, false, routes, true, fail).await;
    let steps = vec![
        CampaignStep {
            jobs: vec![job("vm1", &[0x01])],
            force_ecu_reset: false,
        },
        CampaignStep {
            jobs: vec![job("ecu1", &[0x02]), job("ecu2", &[0x03])],
            force_ecu_reset: false,
        },
    ];
    let err = engine(&url)
        .with_dialect(Dialect::Legacy)
        .run_campaign(steps, &CameUp, false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ecu2"), "{err}");
    let mut requests = log.read().clone();
    requests.dedup();
    requests
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn legacy_campaign_requests_are_unchanged() {
    // The expected list is this body's output on the engine before the verdict
    // scope existed (origin/main b8b3f59, SOVDd v0.1.16), pasted verbatim; step 1
    // (two jobs) then changed by design when a step transferred every job before
    // arming any: no staging-order probes, and ecu2's failed prepare aborts ecu1
    // (prepared, never executed) instead of rolling it back. Step 0 (one job) is
    // the same.
    assert_eq!(
        legacy_campaign_requests().await,
        [
            "GET /vehicle/v1/components/vm1/data/x-ota-update-mode",
            "POST /vehicle/v1/components/vm1/updates",
            "GET /vehicle/v1/data/x-update-state",
            "PUT /vehicle/v1/components/vm1/x-ota-force-rollback",
            "POST /vehicle/v1/components/vm1/updates",
            "PUT /vehicle/v1/components/vm1/updates/vm1/bulk-data/manifest",
            "PUT /vehicle/v1/components/vm1/updates/vm1/prepare",
            "GET /vehicle/v1/components/vm1/updates/vm1/status",
            "PUT /vehicle/v1/components/vm1/updates/vm1/execute",
            "GET /vehicle/v1/components/vm1/updates/vm1/status",
            "GET /vehicle/v1/components/vm1/status",
            "PUT /vehicle/v1/components/vm1/status/restart",
            "GET /vehicle/v1/components/vm1/status",
            "PUT /vehicle/v1/components/vm1/updates/vm1/x-update-commit",
            "GET /vehicle/v1/components/vm1/updates/vm1/status",
            "GET /vehicle/v1/components/ecu1/data/x-ota-update-mode",
            "GET /vehicle/v1/components/ecu2/data/x-ota-update-mode",
            "POST /vehicle/v1/components/ecu1/updates",
            "PUT /vehicle/v1/components/ecu1/updates/ecu1/bulk-data/manifest",
            "PUT /vehicle/v1/components/ecu1/updates/ecu1/prepare",
            "GET /vehicle/v1/components/ecu1/updates/ecu1/status",
            "POST /vehicle/v1/components/ecu2/updates",
            "PUT /vehicle/v1/components/ecu2/updates/ecu2/bulk-data/manifest",
            "PUT /vehicle/v1/components/ecu2/updates/ecu2/prepare",
            "DELETE /vehicle/v1/components/ecu2/updates/ecu2",
            "DELETE /vehicle/v1/components/ecu1/updates/ecu1",
        ]
    );
}

// =============================================================================
// Verdicts on `/v1` — node operations only, whatever scope the device states
// =============================================================================

/// How the fake `/v1` device's update-status bodies state `x-update.verdict_scope`.
#[cfg(feature = "dialect-v1")]
#[derive(Clone, Copy, Default, PartialEq)]
enum StatusScope {
    /// As the device serves it.
    #[default]
    Served,
    /// Not at all (a `/v1` server that does not state it there).
    Hidden,
    /// As this value.
    Replaced(&'static str),
}

/// The embedder's side of the fake `/v1` device (flat form).
#[cfg(feature = "dialect-v1")]
#[derive(Clone, Copy, Default)]
struct V1Device {
    status_scope: StatusScope,
    /// The members of the node transaction, in the order the node operations
    /// deliver their verdict (a busy member listed first refuses before any is
    /// settled: the device's all or nothing).
    members: &'static [&'static str],
    /// Answer the first update-status read of this component after its execute
    /// with 500 (the engine's execute wait fails while the device executes on).
    fail_execute_poll_of: Option<&'static str>,
    /// Refuse the first update open of each of these "in trial mode", with
    /// `x-update-state` reporting them in trial.
    in_trial: &'static [&'static str],
    /// The `x-update-state` data (JSON) once a node rollback was accepted, until
    /// the node restarts (then `Idle`); `None` keeps the state as it is.
    after_rollback: Option<&'static str>,
    /// Serve no `x-update-state` at all (404), like a device without one.
    no_update_state: bool,
}

/// A node verdict operation: delivers `verdict` to every member's waiting update
/// (`AppState::deliver_verdict`, what the embedding machine manager calls) and
/// answers the §7.14 record; a busy member is 409, like the device.
#[cfg(feature = "dialect-v1")]
fn node_verdict_op(
    state: sovd_api::AppState,
    members: &'static [&'static str],
    op_id: &'static str,
    verdict: sovd_api::state::Verdict,
    acted_key: &'static str,
) -> axum::routing::MethodRouter {
    use axum::response::IntoResponse;
    axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
        let state = state.clone();
        async move {
            for member in members {
                match state.deliver_verdict(member, verdict).await {
                    Ok(_) => {}
                    Err(sovd_api::ApiError::Conflict(m)) => {
                        return (axum::http::StatusCode::CONFLICT, m).into_response()
                    }
                    Err(e) => return e.into_response(),
                }
            }
            let mut result = serde_json::json!({ "skipped": [] });
            result[acted_key] = serde_json::json!(members);
            axum::Json(serde_json::json!({
                "execution_id": "exec-1",
                "operation_id": op_id,
                "status": "completed",
                "result": result,
                "started_at": chrono::Utc::now().to_rfc3339(),
                "nonce": body["nonce"],
            }))
            .into_response()
        }
    })
}

/// Serve the real sovd-api (flat `/v1`) for `backends` plus the embedder's node
/// verdict operations and node restart (every backend restarts) and `dev`'s
/// behaviour, logging every request as `"METHOD path"`.
#[cfg(feature = "dialect-v1")]
async fn serve_v1_device(
    backends: HashMap<String, Arc<dyn DiagnosticBackend>>,
    dev: V1Device,
) -> (String, Arc<RwLock<Vec<String>>>) {
    use axum::response::IntoResponse;
    use sovd_api::state::Verdict;
    let node: Vec<Arc<dyn DiagnosticBackend>> = backends.values().cloned().collect();
    let state = sovd_api::AppState::new(backends);
    let mut routes = axum::Router::new()
        .route(
            "/v1/status/restart",
            axum::routing::put(move || {
                let node = node.clone();
                async move {
                    for b in &node {
                        b.ecu_reset(0x01).await.unwrap();
                    }
                    axum::http::StatusCode::ACCEPTED
                }
            }),
        )
        .route(
            "/v1/operations/x-update-commit/executions",
            node_verdict_op(
                state.clone(),
                dev.members,
                "x-update-commit",
                Verdict::Commit,
                "committed",
            ),
        )
        .route(
            "/v1/operations/x-update-rollback/executions",
            node_verdict_op(
                state.clone(),
                dev.members,
                "x-update-rollback",
                Verdict::Rollback,
                "rolled_back",
            ),
        );
    let idle = serde_json::json!({ "phase": "Idle", "components": [] });
    let update_state = Arc::new(RwLock::new(if dev.in_trial.is_empty() {
        idle.clone()
    } else {
        serde_json::json!({ "phase": "Trial", "components": dev.in_trial })
    }));
    let update_state_r = update_state.clone();
    if !dev.no_update_state {
        routes =
            routes.route(
                "/v1/data/x-update-state",
                axum::routing::get(move || {
                    let data = update_state_r.read().clone();
                    async move {
                        axum::Json(serde_json::json!({ "id": "x-update-state", "data": data }))
                    }
                }),
            );
    }
    let log = Arc::new(RwLock::new(Vec::<String>::new()));
    let refused = Arc::new(RwLock::new(Vec::<String>::new()));
    let armed = Arc::new(AtomicBool::new(false));
    let log_l = log.clone();
    let app = sovd_api::create_router(state)
        .merge(routes)
        .layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (log, refused, armed) = (log_l.clone(), refused.clone(), armed.clone());
                let (update_state, idle) = (update_state.clone(), idle.clone());
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    log.write().push(format!("{method} {path}"));
                    // The node update state follows the node: a rollback leaves
                    // `after_rollback`, the next boot is Idle.
                    if method == axum::http::Method::PUT && path == "/v1/status/restart" {
                        *update_state.write() = idle;
                    } else if let (true, Some(after)) = (
                        method == axum::http::Method::POST
                            && path == "/v1/operations/x-update-rollback/executions",
                        dev.after_rollback,
                    ) {
                        let resp = next.run(req).await;
                        if resp.status().is_success() {
                            *update_state.write() = serde_json::from_str(after).unwrap();
                        }
                        return resp;
                    }
                    let refuse = dev
                        .in_trial
                        .iter()
                        .find(|c| path == format!("/v1/components/{c}/updates"));
                    if let (true, Some(comp)) = (method == axum::http::Method::POST, refuse) {
                        if !refused.read().iter().any(|r| r == comp) {
                            refused.write().push(comp.to_string());
                            return (
                                axum::http::StatusCode::CONFLICT,
                                "start_flash refused: bank set is in trial mode",
                            )
                                .into_response();
                        }
                    }
                    if let Some(comp) = dev.fail_execute_poll_of {
                        let prefix = format!("/v1/components/{comp}/updates/");
                        if path.starts_with(&prefix) {
                            if method == axum::http::Method::PUT && path.ends_with("/execute") {
                                armed.store(true, Ordering::SeqCst);
                            } else if method == axum::http::Method::GET
                                && path.ends_with("/status")
                                && armed.swap(false, Ordering::SeqCst)
                            {
                                return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "poll")
                                    .into_response();
                            }
                        }
                    }
                    let resp = next.run(req).await;
                    let is_status = method == axum::http::Method::GET
                        && path.contains("/updates/")
                        && path.ends_with("/status");
                    if dev.status_scope == StatusScope::Served || !is_status {
                        return resp;
                    }
                    let (mut parts, body) = resp.into_parts();
                    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    let mut json: serde_json::Value = match serde_json::from_slice(&bytes) {
                        Ok(v) => v,
                        Err(_) => return axum::response::Response::from_parts(parts, bytes.into()),
                    };
                    if let Some(x) = json.get_mut("x-update").and_then(|x| x.as_object_mut()) {
                        match dev.status_scope {
                            StatusScope::Hidden => {
                                x.remove("verdict_scope");
                            }
                            StatusScope::Replaced(v) => {
                                x.insert("verdict_scope".into(), v.into());
                            }
                            StatusScope::Served => {}
                        }
                    }
                    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
                    axum::response::Response::from_parts(parts, json.to_string().into())
                }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (format!("http://127.0.0.1:{port}"), log)
}

/// The verdicts of `log`: per-update verbs, force-rollbacks and node operations.
#[cfg(feature = "dialect-v1")]
fn verdicts_sent(log: &RwLock<Vec<String>>) -> Vec<String> {
    log.read()
        .iter()
        .filter(|l| {
            ["/x-update-commit", "/x-update-rollback", "/x-ota-"]
                .iter()
                .any(|v| l.contains(v))
                && !l.starts_with("GET ")
        })
        .cloned()
        .collect()
}

/// Backends by id.
#[cfg(feature = "dialect-v1")]
fn backends_of(list: &[Arc<TestBackend>]) -> HashMap<String, Arc<dyn DiagnosticBackend>> {
    list.iter()
        .map(|b| {
            let backend: Arc<dyn DiagnosticBackend> = b.clone();
            (b.info.id.clone(), backend)
        })
        .collect()
}

#[cfg(feature = "dialect-v1")]
fn node_member(id: &str) -> Arc<TestBackend> {
    Arc::new(TestBackend::new(id).with_scope(sovd_core::VerdictScope::Node))
}

#[cfg(feature = "dialect-v1")]
fn update_member(id: &str) -> Arc<TestBackend> {
    Arc::new(TestBackend::new(id).with_scope(sovd_core::VerdictScope::Update))
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_commit_settles_every_update_of_the_step_by_one_node_commit() {
    // vm1 and vm2 state scope `node`, ecu1 states `update`: commit is a node
    // operation, so one node commit settles the step and no per-update verdict
    // is sent.
    let (vm1, vm2, ecu1) = (
        node_member("vm1"),
        node_member("vm2"),
        update_member("ecu1"),
    );
    let dev = V1Device {
        members: &["vm1", "vm2", "ecu1"],
        ..Default::default()
    };
    let (url, log) =
        serve_v1_device(backends_of(&[vm1.clone(), vm2.clone(), ecu1.clone()]), dev).await;
    let eng = engine(&url).with_dialect(Dialect::V1);

    let p = plan(&[("vm1", &[0x01]), ("vm2", &[0x02]), ("ecu1", &[0x03])]);
    let mut ecus = stage_and_reset(&eng, &p).await;
    eng.commit_all(&mut ecus).await.unwrap();

    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-commit/executions"]
    );
    assert!(
        ecus.iter().all(|e| e.state == EcuState::Committed),
        "{ecus:?}"
    );
    for b in [&vm1, &vm2, &ecu1] {
        assert_eq!(
            *b.flash_state.read(),
            FlashState::Committed,
            "{}",
            b.info.id
        );
    }
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_execute_failure_rolls_node_members_back_by_one_node_rollback() {
    // vm1 and vm2 are executed (not restarted) when ecu1's execute fails: one node
    // rollback covers both, and no per-update verb reaches a member.
    let (vm1, vm2) = (node_member("vm1"), node_member("vm2"));
    let ecu1 = update_member("ecu1");
    let dev = V1Device {
        members: &["vm1", "vm2"],
        fail_execute_poll_of: Some("ecu1"),
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[vm1.clone(), vm2.clone(), ecu1]), dev).await;

    let p = plan(&[("vm1", &[0x01]), ("vm2", &[0x02]), ("ecu1", &[0x03])]);
    let err = engine(&url).with_dialect(Dialect::V1).stage_all(&p).await;
    assert!(err.is_err());

    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
    assert_eq!(*vm1.flash_state.read(), FlashState::RolledBack);
    assert_eq!(*vm2.flash_state.read(), FlashState::RolledBack);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_execute_failure_rolls_mixed_scopes_back_by_one_node_rollback() {
    // vm1 (scope `node`) and ecu1 (scope `update`) are executed when vm2's
    // execute fails: one node rollback covers both, no per-update verb is sent.
    let (vm1, ecu1, vm2) = (
        node_member("vm1"),
        update_member("ecu1"),
        node_member("vm2"),
    );
    let dev = V1Device {
        members: &["vm1", "ecu1"],
        fail_execute_poll_of: Some("vm2"),
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[vm1.clone(), ecu1.clone(), vm2]), dev).await;

    let p = plan(&[("vm1", &[0x01]), ("ecu1", &[0x02]), ("vm2", &[0x03])]);
    let err = engine(&url).with_dialect(Dialect::V1).stage_all(&p).await;
    assert!(err.unwrap_err().to_string().contains("vm2"));

    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
    assert_eq!(*vm1.flash_state.read(), FlashState::RolledBack);
    assert_eq!(*ecu1.flash_state.read(), FlashState::RolledBack);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_transfer_failure_aborts_node_members_without_a_rollback() {
    // ecu1's registration fails while vm1 and vm2 are prepared, not executed:
    // nothing is armed, so both are aborted and no verdict is sent.
    let (vm1, vm2) = (node_member("vm1"), node_member("vm2"));
    let ecu1 = update_member("ecu1");
    *ecu1.fail_flash.write() = Some("simulated flash failure".into());
    let dev = V1Device {
        members: &["vm1", "vm2"],
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[vm1.clone(), vm2.clone(), ecu1]), dev).await;

    let p = plan(&[("vm1", &[0x01]), ("vm2", &[0x02]), ("ecu1", &[0x03])]);
    let err = engine(&url).with_dialect(Dialect::V1).stage_all(&p).await;
    assert!(err.unwrap_err().to_string().contains("ecu1"));

    assert!(verdicts_sent(&log).is_empty(), "{:?}", verdicts_sent(&log));
    assert!(logged(&log, "/execute").is_empty());
    assert_eq!(
        logged(&log, "DELETE "),
        [
            "DELETE /v1/components/vm1/updates/vm1",
            "DELETE /v1/components/vm2/updates/vm2"
        ]
    );
    assert_eq!(*vm1.flash_state.read(), FlashState::AwaitingActivation);
    assert_eq!(*vm2.flash_state.read(), FlashState::AwaitingActivation);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_rollback_refused_while_an_update_executes_is_sent_again_once_it_waits() {
    // vm2's execute wait fails while the device still executes it (its finalize
    // takes a while): the node rollback is refused 409 until vm2 waits for a
    // verdict, then sent once more and accepted.
    let vm1 = node_member("vm1");
    let vm2 = Arc::new(
        TestBackend::new("vm2")
            .with_scope(sovd_core::VerdictScope::Node)
            .with_finalize_delay(std::time::Duration::from_millis(1500)),
    );
    let dev = V1Device {
        members: &["vm2", "vm1"],
        fail_execute_poll_of: Some("vm2"),
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[vm1.clone(), vm2.clone()]), dev).await;

    let p = plan(&[("vm1", &[0x01]), ("vm2", &[0x02])]);
    let err = engine(&url).with_dialect(Dialect::V1).stage_all(&p).await;
    assert!(err.is_err());

    assert_eq!(
        verdicts_sent(&log),
        [
            "POST /v1/operations/x-update-rollback/executions",
            "POST /v1/operations/x-update-rollback/executions"
        ]
    );
    assert_eq!(*vm1.flash_state.read(), FlashState::RolledBack);
    assert_eq!(*vm2.flash_state.read(), FlashState::RolledBack);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_trial_recovery_of_node_members_is_one_node_rollback() {
    // vm1 and vm2 are both refused "in trial": one node rollback recovers the node
    // transaction for both, and no force-rollback is sent to a member.
    let (vm1, vm2) = (node_member("vm1"), node_member("vm2"));
    let dev = V1Device {
        members: &["vm1", "vm2"],
        in_trial: &["vm1", "vm2"],
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[vm1, vm2]), dev).await;

    let p = plan(&[("vm1", &[0x01]), ("vm2", &[0x02])]);
    let statuses = engine(&url)
        .with_dialect(Dialect::V1)
        .stage_all(&p)
        .await
        .expect("recovered");

    assert!(
        statuses.iter().all(|e| e.state == EcuState::Staged),
        "{statuses:?}"
    );
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_trial_recovery_of_an_update_member_is_the_node_rollback() {
    // vm1 states scope `update`: rollback is still a node operation, never its
    // force-rollback.
    let dev = V1Device {
        members: &["vm1"],
        in_trial: &["vm1"],
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&[update_member("vm1")]), dev).await;

    let statuses = engine(&url)
        .with_dialect(Dialect::V1)
        .stage_all(&plan(&[("vm1", &[0x01])]))
        .await
        .expect("recovered");

    assert_eq!(statuses[0].state, EcuState::Staged);
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
}

// --- the node restart a rollback owes ----------------------------------------

/// The node rolled back `vm1` and `vm2` and owes a restart until it boots again.
#[cfg(feature = "dialect-v1")]
const OWES_ROLLBACK_RESTART: &str =
    r#"{"phase":"RebootPending","reboot_reason":"rollback","components":["vm1","vm2"]}"#;

/// Stage `vm1` and `vm2` as one node transaction on a `/v1` device whose
/// `x-update-state` reads `after_rollback` once the node rollback is in (`None`:
/// a device that serves no `x-update-state`), both
/// activated (in trial); the engine, the statuses, the members and the request
/// log, cleared after staging.
#[cfg(feature = "dialect-v1")]
async fn in_trial_on_v1(
    after_rollback: Option<&'static str>,
) -> (
    FlashEngine,
    Vec<EcuStatus>,
    [Arc<TestBackend>; 2],
    Arc<RwLock<Vec<String>>>,
) {
    let members = [node_member("vm1"), node_member("vm2")];
    let dev = V1Device {
        members: &["vm1", "vm2"],
        after_rollback,
        no_update_state: after_rollback.is_none(),
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&members), dev).await;
    let eng = engine(&url).with_dialect(Dialect::V1);
    let mut ecus = eng
        .stage_all(&plan(&[("vm1", &[0x01]), ("vm2", &[0x02])]))
        .await
        .unwrap();
    for e in &mut ecus {
        e.state = EcuState::Activated;
    }
    for b in &members {
        *b.flash_state.write() = FlashState::Activated;
    }
    log.write().clear();
    (eng, ecus, members, log)
}

/// Roll the step back with `rollback_all`: one node rollback, the members read
/// `RolledBack`; the request log.
#[cfg(feature = "dialect-v1")]
async fn rolled_back_on_v1(
    after_rollback: Option<&'static str>,
    restart: bool,
) -> (FlashEngine, [Arc<TestBackend>; 2], Arc<RwLock<Vec<String>>>) {
    let (eng, mut ecus, members, log) = in_trial_on_v1(after_rollback).await;
    let eng = eng.with_rollback_restart(restart);
    eng.rollback_all(&mut ecus).await.unwrap();
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
    assert!(
        ecus.iter().all(|e| e.state == EcuState::RolledBack),
        "{ecus:?}"
    );
    (eng, members, log)
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_owing_a_restart_restarts_the_node_once() {
    // The node says the rollback owes a restart: the engine restarts the node
    // once and returns after the new boot.
    let (eng, members, log) = rolled_back_on_v1(Some(OWES_ROLLBACK_RESTART), true).await;
    assert_eq!(logged(&log, "/status/restart"), ["PUT /v1/status/restart"]);
    assert!(members.iter().all(|b| b.reset_count() == 1));
    assert!(!eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_restart_left_to_the_caller_reads_as_owed() {
    let (eng, members, log) = rolled_back_on_v1(Some(OWES_ROLLBACK_RESTART), false).await;
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert!(members.iter().all(|b| b.reset_count() == 0));
    assert!(eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_owing_no_restart_restarts_nothing() {
    let (eng, _, log) = rolled_back_on_v1(Some(r#"{"phase":"Idle","components":[]}"#), true).await;
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert_eq!(
        logged(&log, "x-update-state"),
        ["GET /v1/data/x-update-state"]
    );
    assert!(!eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_restart_owed_for_an_activation_is_not_the_rollbacks() {
    let (eng, _, log) = rolled_back_on_v1(
        Some(r#"{"phase":"RebootPending","reboot_reason":"activation","components":["vm1"]}"#),
        true,
    )
    .await;
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert!(!eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_on_a_device_without_reboot_reason_restarts_nothing() {
    // An older device states no reason: the restart is not known to be the
    // rollback's, so none is sent.
    let (eng, _, log) = rolled_back_on_v1(
        Some(r#"{"phase":"RebootPending","components":["vm1","vm2"]}"#),
        true,
    )
    .await;
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert_eq!(
        logged(&log, "x-update-state"),
        ["GET /v1/data/x-update-state"]
    );
    assert!(!eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_on_a_device_without_the_update_state_restarts_nothing() {
    // The device serves no `x-update-state` (404): it owes no restart.
    let (eng, _, log) = rolled_back_on_v1(None, true).await;
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert_eq!(
        logged(&log, "x-update-state"),
        ["GET /v1/data/x-update-state"]
    );
    assert!(!eng.rollback_restart_owed().await.unwrap());
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_rollback_owing_a_restart_without_a_member_fails_at_once() {
    // A restart is owed but no member names a witness: the engine says the
    // rollback was done and does not wait on nothing.
    let (eng, mut ecus, _, log) = in_trial_on_v1(Some(
        r#"{"phase":"RebootPending","reboot_reason":"rollback","components":[]}"#,
    ))
    .await;
    let err = eng.rollback_all(&mut ecus).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "flash failed for node: rolled back; restart owed but the update state names no member"
    );
    assert!(
        ecus.iter().all(|e| e.state == EcuState::RolledBack),
        "{ecus:?}"
    );
    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_node_rollback_without_a_list_restarts_the_node_witnessed_by_the_state() {
    // `rollback_node_trials` knows no component: the witness is the first member
    // the update state names (vm2 here).
    let (eng, _, members, log) = in_trial_on_v1(Some(
        r#"{"phase":"RebootPending","reboot_reason":"rollback","components":["vm2","vm1"]}"#,
    ))
    .await;
    eng.rollback_node_trials().await.unwrap();
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-rollback/executions"]
    );
    assert_eq!(logged(&log, "/status/restart"), ["PUT /v1/status/restart"]);
    assert!(members.iter().all(|b| b.reset_count() == 1));
    assert!(!logged(&log, "GET /v1/components/vm2/status").is_empty());
    assert!(logged(&log, "GET /v1/components/vm1/status").is_empty());
}

#[cfg(feature = "dialect-legacy")]
#[tokio::test]
async fn legacy_rollback_reads_no_update_state_and_restarts_nothing() {
    // The legacy tree has no restart a rollback owes: neither the node rollback
    // of `rollback_all` nor `rollback_node_trials` reads the update state or
    // restarts anything.
    let (url, log) = serve_logged(
        vm1_backend(),
        false,
        verdict_routes(&[("/vehicle/v1/operations/x-update-rollback/executions", None)]),
        false,
        None,
    )
    .await;
    let eng = force_reset_engine(url).with_dialect(Dialect::Legacy);
    let mut ecus = activated_vm1();
    eng.rollback_all(&mut ecus).await.unwrap();
    assert_eq!(ecus[0].state, EcuState::RolledBack);
    eng.rollback_node_trials().await.unwrap();
    assert!(!eng.rollback_restart_owed().await.unwrap());

    assert_eq!(
        *log.read(),
        [
            "POST /vehicle/v1/operations/x-update-rollback/executions",
            "POST /vehicle/v1/operations/x-update-rollback/executions"
        ]
    );
}

/// A signed application (container image) envelope for `comp` and the trust
/// anchor that validates it.
#[cfg(feature = "dialect-v1")]
fn application_envelope(comp: &str) -> (Vec<u8>, Vec<u8>) {
    use sumo_offboard::image_builder::{ComponentSpec, MultiComponentBuilder};
    let key = keygen::generate_signing_key(keygen::ES256).unwrap();
    let envelope = MultiComponentBuilder::new()
        .sequence_number(1)
        .signing_time(1_700_000_000)
        .add_component(ComponentSpec {
            id: vec![comp.to_string(), "container_image".to_string()],
            digest: vec![0x11; 32],
            size: 4,
            uri: "#image".to_string(),
            encryption_info: None,
        })
        .build(&key)
        .unwrap();
    (envelope, key.public_key_bytes())
}

/// Stage an application on `backend` (`/v1`), which waits for a verdict, then
/// commit it; the verdicts sent.
#[cfg(feature = "dialect-v1")]
async fn application_settled(
    backend: Arc<TestBackend>,
    members: &'static [&'static str],
) -> Vec<String> {
    let dev = V1Device {
        members,
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(std::slice::from_ref(&backend)), dev).await;
    let (envelope, anchor) = application_envelope("app1");
    let eng = FlashEngine::new(
        url,
        Arc::new(NoAuth),
        anchor,
        EngineTimeouts::default(),
        false,
        None,
    )
    .with_dialect(Dialect::V1);

    let mut ecus = eng.stage_all(&plan(&[("app1", &envelope)])).await.unwrap();
    assert_eq!(ecus[0].update_type, UpdateType::Application);
    assert_eq!(
        ecus[0].state,
        EcuState::Activated,
        "it waits for a verdict: in trial, not committed"
    );
    eng.reset_all(&mut ecus).await.unwrap();
    assert!(verdicts_sent(&log).is_empty());
    // An application runs without a restart.
    *backend.flash_state.write() = FlashState::Activated;
    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(ecus[0].state, EcuState::Committed);
    assert_eq!(*backend.flash_state.read(), FlashState::Committed);
    verdicts_sent(&log)
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_application_stating_update_scope_is_settled_by_the_node_commit() {
    assert_eq!(
        application_settled(update_member("app1"), &["app1"]).await,
        ["POST /v1/operations/x-update-commit/executions"]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_application_of_a_node_member_is_settled_by_the_node_commit() {
    assert_eq!(
        application_settled(node_member("app1"), &["app1"]).await,
        ["POST /v1/operations/x-update-commit/executions"]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_whatever_scope_the_device_states_one_node_verdict_settles_the_step() {
    // Scope `node`, `update`, none, or one the engine does not know: the engine
    // does not ask (no component read for a scope) and settles the step by one
    // node commit or rollback, no per-update verdict.
    let cases = [
        (true, StatusScope::Served),
        (false, StatusScope::Served),
        (true, StatusScope::Hidden),
        (true, StatusScope::Replaced("fleet")),
    ];
    for (node, status_scope) in cases {
        let member = if node { node_member } else { update_member };
        for commit in [true, false] {
            let (vm1, ecu1) = (member("vm1"), member("ecu1"));
            let dev = V1Device {
                status_scope,
                members: &["vm1", "ecu1"],
                ..Default::default()
            };
            let (url, log) = serve_v1_device(backends_of(&[vm1.clone(), ecu1.clone()]), dev).await;
            let eng = engine(&url).with_dialect(Dialect::V1);
            let p = plan(&[("vm1", &[0x01]), ("ecu1", &[0x02])]);
            // The verdict alone is under test: the step's restart is skipped.
            let mut ecus = eng.stage_all(&p).await.unwrap();
            for e in &mut ecus {
                e.state = EcuState::Activated;
            }
            for b in [&vm1, &ecu1] {
                *b.flash_state.write() = FlashState::Activated;
            }

            let (op, state, flash) = if commit {
                eng.commit_all(&mut ecus).await.unwrap();
                (
                    "x-update-commit",
                    EcuState::Committed,
                    FlashState::Committed,
                )
            } else {
                eng.rollback_all(&mut ecus).await.unwrap();
                (
                    "x-update-rollback",
                    EcuState::RolledBack,
                    FlashState::RolledBack,
                )
            };
            assert_eq!(
                verdicts_sent(&log),
                [format!("POST /v1/operations/{op}/executions")]
            );
            assert!(
                !log.read()
                    .iter()
                    .any(|l| l == "GET /v1/components/vm1" || l == "GET /v1/components/ecu1"),
                "a component read for a scope"
            );
            assert!(ecus.iter().all(|e| e.state == state), "{ecus:?}");
            assert_eq!(*vm1.flash_state.read(), flash);
            assert_eq!(*ecu1.flash_state.read(), flash);
        }
    }
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn v1_forced_node_reset_does_not_change_the_verdict() {
    // With or without the step's `force_ecu_reset`, one node commit.
    let dev = V1Device {
        status_scope: StatusScope::Hidden,
        members: &["vm1"],
        ..Default::default()
    };
    let (url, log) = serve_v1_device(vm1_backend(), dev).await;

    let eng = engine(&url).with_dialect(Dialect::V1);
    let mut ecus = stage_and_reset(&eng, &plan(&[("vm1", &[0x01])])).await;
    eng.commit_all(&mut ecus).await.unwrap();
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-commit/executions"]
    );

    log.write().clear();
    let mut ecus = activated_vm1();
    force_reset_engine(url)
        .with_dialect(Dialect::V1)
        .commit_all(&mut ecus)
        .await
        .unwrap();
    assert_eq!(
        verdicts_sent(&log),
        ["POST /v1/operations/x-update-commit/executions"]
    );
}

/// A banked member of the node transaction declaring `reset_kind`; with
/// `in_effect` its execute alone puts the update in effect (`EXECUTED`).
#[cfg(feature = "dialect-v1")]
fn member_owing(id: &str, reset_kind: sovd_core::ResetKind, in_effect: bool) -> Arc<TestBackend> {
    let b = TestBackend::new(id)
        .with_scope(sovd_core::VerdictScope::Node)
        .with_reset_kind(reset_kind);
    Arc::new(if in_effect {
        b.in_effect_on_execute()
    } else {
        b
    })
}

/// Run `members` as one forced (`force_ecu_reset`) campaign step on `/v1`, health
/// gate [`CameUp`], then commit; the final statuses and the request log.
#[cfg(feature = "dialect-v1")]
async fn forced_step(
    members: &[Arc<TestBackend>],
    ids: &'static [&'static str],
) -> (Vec<EcuStatus>, Arc<RwLock<Vec<String>>>) {
    let dev = V1Device {
        members: ids,
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(members), dev).await;
    let steps = vec![CampaignStep {
        jobs: ids.iter().map(|id| job(id, &[0x01])).collect(),
        force_ecu_reset: true,
    }];
    let report = engine(&url)
        .with_dialect(Dialect::V1)
        .run_campaign(steps, &CameUp, false)
        .await
        .unwrap();
    (report.ecus, log)
}

/// Every member's update ended committed, by the one node commit.
#[cfg(feature = "dialect-v1")]
fn assert_committed_by_the_node(
    ecus: &[EcuStatus],
    members: &[Arc<TestBackend>],
    log: &RwLock<Vec<String>>,
) {
    assert!(
        ecus.iter().all(|e| e.state == EcuState::Committed),
        "{ecus:?}"
    );
    for b in members {
        assert_eq!(
            *b.flash_state.read(),
            FlashState::Committed,
            "{}",
            b.info.id
        );
    }
    assert_eq!(
        verdicts_sent(log),
        ["POST /v1/operations/x-update-commit/executions"]
    );
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn forced_step_whose_updates_are_in_effect_issues_no_restart() {
    // Every member reports `none` + `EXECUTED` after its execute (e.g. a rename
    // only): nothing owes a restart, so even the forced step restarts nothing,
    // and the node commit settles it.
    use sovd_core::ResetKind;
    let members = [
        member_owing("vm1", ResetKind::None, true),
        member_owing("vm2", ResetKind::None, true),
    ];
    let (ecus, log) = forced_step(&members, &["vm1", "vm2"]).await;

    assert!(logged(&log, "/status/restart").is_empty(), "{log:?}");
    assert!(members.iter().all(|b| b.reset_count() == 0));
    assert_committed_by_the_node(&ecus, &members, &log);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn forced_step_restarts_the_node_once_for_the_members_that_owe_it() {
    // vm1 is in effect and owes nothing, vm2 owes a node restart: one node
    // restart for vm2, and both are settled by the node commit.
    use sovd_core::ResetKind;
    let members = [
        member_owing("vm1", ResetKind::None, true),
        member_owing("vm2", ResetKind::RequiresEcuReset, false),
    ];
    let (ecus, log) = forced_step(&members, &["vm1", "vm2"]).await;

    assert_eq!(logged(&log, "/status/restart"), ["PUT /v1/status/restart"]);
    assert_committed_by_the_node(&ecus, &members, &log);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn forced_step_restarts_an_update_owing_none_that_is_not_in_effect() {
    // `none` alone is not enough: an update not yet `EXECUTED` keeps the forced
    // node restart.
    let members = [member_owing("vm1", sovd_core::ResetKind::None, false)];
    let (ecus, log) = forced_step(&members, &["vm1"]).await;

    assert_eq!(logged(&log, "/status/restart"), ["PUT /v1/status/restart"]);
    assert_committed_by_the_node(&ecus, &members, &log);
}

#[cfg(feature = "dialect-v1")]
#[tokio::test]
async fn forced_step_restarts_the_node_when_the_update_status_is_unreadable() {
    // The status read fails (the update is not found): the forced step fails
    // closed to its node restart and settles as before.
    let members = [member_owing("vm1", sovd_core::ResetKind::None, true)];
    let dev = V1Device {
        members: &["vm1"],
        ..Default::default()
    };
    let (url, log) = serve_v1_device(backends_of(&members), dev).await;
    let eng = engine(&url)
        .with_dialect(Dialect::V1)
        .with_force_ecu_reset(true);

    let mut ecus = eng.stage_all(&plan(&[("vm1", &[0x01])])).await.unwrap();
    ecus[0].update_id = Some("gone".into());
    eng.reset_all(&mut ecus).await.unwrap();
    assert_eq!(ecus[0].state, EcuState::Activated);
    assert_eq!(logged(&log, "/status/restart"), ["PUT /v1/status/restart"]);
    assert!(!logged(&log, "GET /v1/components/vm1/updates/gone/status").is_empty());

    eng.commit_all(&mut ecus).await.unwrap();
    assert_committed_by_the_node(&ecus, &members, &log);
}

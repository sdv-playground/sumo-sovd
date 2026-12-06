//! `FlashEngine` — the shared SOVD flash execution core: `guard → stage →
//! reset (coalesced) → commit | rollback`, driven by a normalized [`FlashPlan`]
//! and an injected [`TokenSource`]. Campaign and rig are thin adapters that
//! produce a plan and supply a token; the device is the single source of truth
//! for `reset_kind` / `update_mode` (read off the wire here, never in the plan).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use sovd_client::{Dialect, Paths, SovdClient};
use tracing::{error, info, warn};

use crate::ecu;
use crate::error::EngineError;
use crate::types::{
    CampaignReport, CampaignStep, EcuState, EcuStatus, EngineTimeouts, FlashJob, FlashPlan,
    HealthCheck, TokenSource, UpdateType,
};

/// Subset of the device's `x-ota-update-mode` payload the engine reads: the
/// no-mix guard uses `supports_rollback`; the singleshot reset uses `reset_kind`.
#[derive(serde::Deserialize)]
struct UpdateModeProbe {
    #[serde(default)]
    supports_rollback: bool,
    #[serde(default)]
    reset_kind: String,
}

/// Where the device answers SOVD right now. A device can move base across a
/// node restart (e.g. plain http while unprovisioned, https after the restart
/// that applies provisioning), so the engine asks the caller after observing
/// the node down — see [`FlashEngine::with_base_resolver`].
#[async_trait::async_trait]
pub trait BaseResolver: Send + Sync {
    /// The base URL the device answers on right now, or None if it answers nowhere yet.
    async fn resolve(&self) -> Option<String>;
}

/// An update a verdict settles: `(component, gateway, update_id)`.
type Verdictable = (String, Option<String>, String);

#[derive(Clone)]
pub struct FlashEngine {
    /// The device base URL. Shared (not per-clone) so a base the witness wait
    /// re-resolved after a restart is seen by every clone — `run_campaign`'s
    /// per-step engines included. Read via [`server_url`](Self::server_url).
    server_url: Arc<RwLock<String>>,
    /// Asked for the device's current base after a node or component restart;
    /// `None` (the default) keeps `server_url` fixed for the engine's lifetime.
    base_resolver: Option<Arc<dyn BaseResolver>>,
    /// The caller's token source behind the plain-http guard — see
    /// [`with_dialect`](Self::with_dialect).
    token: Arc<GuardedTokens>,
    trust_anchor: Vec<u8>,
    timeouts: EngineTimeouts,
    /// Skip TLS certificate verification on the device endpoint (the `curl -k`
    /// equivalent), threaded into every device-facing `SovdClient`/`FlashClient`
    /// the engine builds. `false` (the default) is full verification —
    /// byte-identical to before this knob existed. Set when the device's leaf
    /// SAN won't match the dialled host (e.g. a `127.0.0.1` rig over HTTPS).
    insecure: bool,
    /// PEM-encoded CA root to pin the device endpoint's TLS cert against — the
    /// verifying alternative to [`insecure`](Self::insecure), threaded into every
    /// device-facing `SovdClient`/`FlashClient` the engine builds. `Some` pins
    /// that CA (the leaf must chain to it); `None` (the default) falls back to
    /// the `insecure` behaviour — byte-identical to before this knob existed.
    ca_cert_pem: Option<Vec<u8>>,
    /// Force every staged component through the ONE-node-reboot activation path
    /// (`RequiresEcuReset`) instead of each component's declared reset_kind. The
    /// workshop campaign sets this so a banked step activates via a single node
    /// reboot — both banks boot their new images together via the boot selector,
    /// rather than racy per-component relaunches. Field/OTA leaves it false: the
    /// onboard orchestrator never reboots a moving vehicle; activation waits for
    /// the next power cycle.
    force_ecu_reset: bool,
    /// Restart the node after a node rollback that leaves it owing a restart —
    /// see [`with_rollback_restart`](Self::with_rollback_restart).
    rollback_restart: bool,
    /// The SOVD tree the engine speaks — see [`with_dialect`](Self::with_dialect).
    dialect: Dialect,
    /// The device's path map for `dialect`, resolved once on the first device
    /// request and shared across clones like `server_url`. Every client and
    /// request the engine makes takes its paths from here.
    paths: Arc<tokio::sync::OnceCell<Paths>>,
}

impl FlashEngine {
    pub fn new(
        server_url: impl Into<String>,
        token: Arc<dyn TokenSource>,
        trust_anchor: Vec<u8>,
        timeouts: EngineTimeouts,
        insecure: bool,
        ca_cert_pem: Option<Vec<u8>>,
    ) -> Self {
        let server_url = Arc::new(RwLock::new(server_url.into()));
        let dialect = Dialect::default();
        Self {
            token: Arc::new(GuardedTokens {
                inner: token,
                server_url: server_url.clone(),
                v1: dialect_is_v1(dialect),
            }),
            server_url,
            base_resolver: None,
            trust_anchor,
            timeouts,
            insecure,
            ca_cert_pem,
            force_ecu_reset: false,
            rollback_restart: true,
            dialect,
            paths: Arc::default(),
        }
    }

    /// Speak `dialect` to the device; default [`Dialect::default`] (the legacy
    /// tree in a build that has it). `Legacy` resolves without a request. `V1`
    /// discovers the node the device presents once, on the first device request
    /// (`GET /v1/components`, see `SovdClient::discover_node`), and then speaks the
    /// node form on a node server, the flat `/v1` form otherwise; a failed
    /// discovery fails that request. There is no fallback between the trees.
    ///
    /// On `V1` the engine never sends a non-empty bearer token to a plain
    /// `http://` base: such a token request fails with
    /// [`EngineError::PlainHttpToken`] instead, and the device must serve https
    /// first. Loopback bases (`localhost`, `127.x.x.x`, `[::1]`) are exempt —
    /// nothing on the wire leaves the machine.
    pub fn with_dialect(mut self, dialect: Dialect) -> Self {
        self.dialect = dialect;
        self.paths = Arc::default();
        self.token = Arc::new(GuardedTokens {
            inner: self.token.inner.clone(),
            server_url: self.server_url.clone(),
            v1: dialect_is_v1(dialect),
        });
        self
    }

    /// Activate every staged component via one coalesced node reboot rather than
    /// its declared reset_kind — see [`force_ecu_reset`](Self::force_ecu_reset).
    pub fn with_force_ecu_reset(mut self, force: bool) -> Self {
        self.force_ecu_reset = force;
        self
    }

    /// After a node rollback that leaves the node owing a restart (the
    /// rolled-back members keep running until the node boots again), the engine
    /// restarts the node once and waits for the new boot; the default. `false`
    /// leaves the restart to the caller, who reads it as owed via
    /// [`rollback_restart_owed`](Self::rollback_restart_owed).
    pub fn with_rollback_restart(mut self, restart: bool) -> Self {
        self.rollback_restart = restart;
        self
    }

    /// Re-resolve the device base after a node or component restart: once the
    /// witness wait observes the server down, it asks `resolver` where the
    /// device is now and follows a changed base — for the wait and for
    /// everything afterwards on this engine (and its clones). Without one, the
    /// base is fixed.
    pub fn with_base_resolver(mut self, resolver: Arc<dyn BaseResolver>) -> Self {
        self.base_resolver = Some(resolver);
        self
    }

    /// The device base URL the engine currently talks to — the constructor's,
    /// or the one a [`BaseResolver`] moved it to after a restart.
    pub fn server_url(&self) -> String {
        self.server_url.read().unwrap().clone()
    }

    /// No-mix guard: read each component's `x-ota-update-mode` and reject a
    /// plan that mixes rollbackable (banked) + irreversible (singleshot, e.g.
    /// the HSM keystore) components — a rollback would leave the device
    /// undefined. Components the device doesn't report are skipped (graceful on
    /// older firmware). Reads at the top-level component id (`read_data` has no
    /// sub-entity form) — correct for campaign + rig's top-level components.
    pub async fn guard(&self, plan: &FlashPlan) -> Result<(), EngineError> {
        let mut rollbackable = Vec::new();
        let mut irreversible = Vec::new();
        for job in &plan.jobs {
            let client = self.sovd_client(&job.component_id).await?;
            if let Ok(resp) = client
                .read_data(&job.component_id, "x-ota-update-mode")
                .await
            {
                if let Ok(mode) = serde_json::from_value::<UpdateModeProbe>(resp.value) {
                    if mode.supports_rollback {
                        rollbackable.push(job.component_id.clone());
                    } else {
                        irreversible.push(job.component_id.clone());
                    }
                }
            }
        }
        if !rollbackable.is_empty() && !irreversible.is_empty() {
            return Err(EngineError::MixedUpdateModes {
                rollbackable,
                irreversible,
            });
        }
        Ok(())
    }

    /// Stage every job to AwaitingReboot. Does NOT reset. **Precondition:** the
    /// driver has unlocked each component (UDS) before this call.
    ///
    /// Two phases, in plan order (the device protocol's orchestrator sequence):
    /// 1. transfer — register, upload and prepare EVERY job;
    /// 2. arm — only once all are prepared, execute each.
    ///
    /// The device refuses to register or upload an update on a node that owes an
    /// activation reboot (an armed `requires_ecu_reset` component); it does not
    /// gate prepare or execute. Transferring everything before arming anything
    /// keeps every registration ahead of the first arm, whatever the components'
    /// reset kinds. A transfer failure arms nothing: every update the step
    /// registered is aborted, nothing is rolled back. An execute failure rolls
    /// back the executed ones (pure SOVD) and aborts the rest.
    pub async fn stage_all(&self, plan: &FlashPlan) -> Result<Vec<EcuStatus>, EngineError> {
        let total = plan.jobs.len();
        info!(ecus = total, "starting flash — stage phase");

        let mut statuses: Vec<EcuStatus> = plan
            .jobs
            .iter()
            .map(|j| EcuStatus {
                component_id: j.component_id.clone(),
                gateway_id: j.gateway_id.clone(),
                state: EcuState::Pending,
                update_type: UpdateType::Firmware,
                active_version: None,
                previous_version: None,
                error: None,
                update_id: None,
            })
            .collect();

        // Each executed update awaiting a verdict.
        let mut staged: Vec<String> = Vec::new();
        let mut run = ecu::StagingRun {
            tokens: &*self.token,
            node_trial_rolled_back: false,
        };
        let paths = self.paths().await?;

        // Phase 1 — transfer: register, upload and prepare every job.
        let mut prepared: Vec<ecu::PreparedUpdate> = Vec::new();
        for (i, job) in plan.jobs.iter().enumerate() {
            let comp = &job.component_id;
            info!(component = %comp, progress = format!("{}/{}", i + 1, total), "staging ECU");
            statuses[i].state = EcuState::Flashing;

            let token = match self.token.token(comp).await {
                Ok(token) => token,
                Err(e) => {
                    self.abort_prepared(&plan.jobs, &prepared).await;
                    return Err(e);
                }
            };
            match ecu::flash_ecu_to_staging(
                job,
                &self.server_url(),
                &paths,
                &self.trust_anchor,
                &token,
                self.insecure,
                self.ca_cert_pem.as_deref(),
                &mut run,
            )
            .await
            {
                Ok(update) => prepared.push(update),
                Err(e) => {
                    statuses[i].state = EcuState::Failed;
                    statuses[i].error = Some(format!("{e}"));
                    error!(component = %comp, error = %e, "ECU staging failed");
                    // Nothing is armed yet: abort what the step registered.
                    self.abort_prepared(&plan.jobs, &prepared).await;
                    return Err(EngineError::FlashFailed {
                        component: comp.clone(),
                        message: format!("{e}"),
                    });
                }
            }
        }

        // Phase 2 — arm: execute each prepared update.
        let names: Vec<&str> = plan.jobs.iter().map(|j| j.component_id.as_str()).collect();
        info!(components = ?names, "transfer phase complete — every update prepared, arming");
        for (i, (job, update)) in plan.jobs.iter().zip(&prepared).enumerate() {
            let comp = &job.component_id;
            let executed = match self.token.token(comp).await {
                Ok(token) => ecu::execute_prepared(
                    job,
                    update,
                    &self.server_url(),
                    &paths,
                    &token,
                    self.insecure,
                    self.ca_cert_pem.as_deref(),
                )
                .await
                .map_err(|e| {
                    statuses[i].state = EcuState::Failed;
                    statuses[i].error = Some(format!("{e}"));
                    error!(component = %comp, error = %e, "ECU staging failed");
                    EngineError::FlashFailed {
                        component: comp.clone(),
                        message: format!("{e}"),
                    }
                }),
                Err(e) => Err(e),
            };
            let result = match executed {
                Ok(result) => result,
                Err(e) => {
                    // This update and the ones after it are not armed: abort
                    // them; roll back the executed ones.
                    self.abort_prepared(&plan.jobs[i..], &prepared[i..]).await;
                    let failed = Some((
                        comp.as_str(),
                        job.gateway_id.as_deref(),
                        update.update_id.clone(),
                    ));
                    self.rollback_staged(&staged, &mut statuses, failed).await;
                    return Err(e);
                }
            };
            statuses[i].update_type = result.update_type;
            statuses[i].update_id = Some(result.update_id.clone());
            // On `/v1` every execute is orchestrated: an application or
            // removal update can wait for a verdict too. It runs already
            // (nothing to restart), so it is in trial until `commit_all` /
            // `rollback_all` settle it — never reported committed before.
            let awaits_settle = result.awaiting_verdict
                && (result.update_type == UpdateType::Firmware || paths.is_v1());
            // Banked components paused at awaiting-verdict enter the
            // Staged → reset → commit pipeline; everything else (auto-
            // completed singleshot, application, policy, removal) is done.
            statuses[i].state = match (result.update_type, result.awaiting_verdict) {
                (UpdateType::Firmware, true) => EcuState::Staged,
                (_, true) if awaits_settle => EcuState::Activated,
                (UpdateType::Firmware, false) => EcuState::Committed,
                // Disable/removal is singleshot-irreversible: it auto-
                // commits like singleshot firmware (never orchestrates, so
                // awaiting_verdict is always false), then reset_all reboots
                // it if it declares a reset_kind.
                (UpdateType::Removal, _) => EcuState::Committed,
                (UpdateType::Application, _) | (UpdateType::Policy, _) => EcuState::Committed,
            };
            statuses[i].active_version = result.active_version;
            statuses[i].previous_version = result.previous_version;
            if awaits_settle {
                staged.push(comp.clone());
            }
            info!(
                component = %comp,
                update_type = ?result.update_type,
                awaiting_verdict = result.awaiting_verdict,
                "ECU staged"
            );
        }

        let fw_count = staged.len();
        let immediate_count = statuses
            .iter()
            .filter(|e| matches!(e.update_type, UpdateType::Application | UpdateType::Policy))
            .count();
        info!(
            firmware = fw_count,
            immediate = immediate_count,
            "stage phase complete"
        );
        Ok(statuses)
    }

    /// Reset all staged ECUs and wait for activation (trial mode), partitioning
    /// by `(parent ECU, reset_kind)` per ISO 17978-3 §7.19:
    /// - `Local` → `PUT components/{id}/status/restart` per component, parallel.
    /// - `RequiresEcuReset` → ONE entity/gateway restart per parent ECU, then
    ///   poll that group in parallel. Coalesces RT + host-OS into one reboot.
    /// - An update whose status says it is already in effect and owes no restart
    ///   (`reset_kind` `none`, state `EXECUTED`) is `Activated` as it stands —
    ///   also under `force_ecu_reset`; a step where nothing owes a restart sends
    ///   no restart at all.
    pub async fn reset_all(&self, ecus: &mut [EcuStatus]) -> Result<(), EngineError> {
        // 1. Staged firmware components carry the update_id captured at staging.
        let mut staged: Vec<(String, Option<String>, String)> = Vec::new();
        for e in ecus.iter().filter(|e| e.state == EcuState::Staged) {
            let update_id = e
                .update_id
                .clone()
                .ok_or_else(|| EngineError::FlashFailed {
                    component: e.component_id.clone(),
                    message: "staged component has no update_id (staging bug)".into(),
                })?;
            staged.push((e.component_id.clone(), e.gateway_id.clone(), update_id));
        }

        // Committed singleshot components (e.g. RT/M7) still need a reboot to RUN
        // the firmware just written, when they declare a reset_kind — there is no
        // trial/verdict (already committed). reset_kind comes off the stable
        // `x-ota-update-mode` (no live update to attach for a committed component).
        let mut ss_local: Vec<(String, Option<String>)> = Vec::new();
        let mut ss_by_ecu: BTreeMap<Option<String>, Vec<String>> = BTreeMap::new();
        for e in ecus.iter().filter(|e| e.state == EcuState::Committed) {
            let kind = self.component_reset_kind(&e.component_id).await.unwrap_or_else(|| {
                // Fail CLOSED: this component was just written irreversibly. If we
                // cannot read whether it needs a reboot, reboot — an unnecessary
                // node reset is bounded and observable; skipping it leaves
                // unverified firmware armed for the next power cycle and lets the
                // step pass a vacuous health gate (exactly what happened when the
                // rig's RT probe failed silently and the M7 reboot was skipped).
                warn!(
                    component = %e.component_id,
                    "update-mode unreadable for committed singleshot — defaulting to requires_ecu_reset"
                );
                sovd_core::ResetKind::RequiresEcuReset
            });
            match kind {
                sovd_core::ResetKind::Local => {
                    ss_local.push((e.component_id.clone(), e.gateway_id.clone()))
                }
                sovd_core::ResetKind::RequiresEcuReset => ss_by_ecu
                    .entry(e.gateway_id.clone())
                    .or_default()
                    .push(e.component_id.clone()),
                sovd_core::ResetKind::None => {}
            }
        }

        if staged.is_empty() && ss_local.is_empty() && ss_by_ecu.is_empty() {
            info!("no ECUs need reset");
            return Ok(());
        }
        let paths = self.paths().await?;

        // 2. Read each staged component's declared reset_kind off the wire.
        let mut local: Vec<(String, Option<String>, String)> = Vec::new();
        let mut by_ecu: BTreeMap<Option<String>, Vec<(String, String)>> = BTreeMap::new();
        let mut none = 0usize;
        for (comp, gw, update_id) in &staged {
            let token = self.token.token(comp).await?;
            let read = ecu::fetch_reset_kind(
                &self.server_url(),
                &paths,
                comp,
                gw.as_deref(),
                update_id,
                &token,
                self.insecure,
                self.ca_cert_pem.as_deref(),
            )
            .await;
            let read = match read {
                Ok(read) => read,
                // Fail CLOSED under the forced reboot: a needless restart is
                // bounded, skipping an owed one is not.
                Err(e) if self.force_ecu_reset => {
                    warn!(
                        component = %comp,
                        error = %e,
                        "update status unreadable — keeping the forced node restart"
                    );
                    (sovd_core::ResetKind::RequiresEcuReset, false)
                }
                Err(e) => return Err(e),
            };
            if let (sovd_core::ResetKind::None, true) = read {
                // Already in effect and owes no restart: nothing to witness.
                info!(component = %comp, "update in effect, no restart owed");
                if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp) {
                    s.state = EcuState::Activated;
                }
                none += 1;
                continue;
            }
            let kind = if self.force_ecu_reset {
                // Workshop campaign: activate the whole step with ONE node reboot,
                // regardless of each component's declared (e.g. Local) reset_kind.
                sovd_core::ResetKind::RequiresEcuReset
            } else {
                read.0
            };
            match kind {
                sovd_core::ResetKind::None | sovd_core::ResetKind::Local => {
                    local.push((comp.clone(), gw.clone(), update_id.clone()));
                }
                sovd_core::ResetKind::RequiresEcuReset => {
                    by_ecu
                        .entry(gw.clone())
                        .or_default()
                        .push((comp.clone(), update_id.clone()));
                }
            }
        }

        info!(
            none,
            local = local.len(),
            requires_ecu_reset = by_ecu.values().map(|v| v.len()).sum::<usize>(),
            ecus_to_reboot = by_ecu.len(),
            "resetting all staged ECUs"
        );

        let mut first_err: Option<EngineError> = None;

        // 3. Local: concurrent per-component restart + boot_id verify.
        if !local.is_empty() {
            let mut set = tokio::task::JoinSet::new();
            for (comp, gw, _update_id) in local {
                let url = self.server_url();
                let paths = paths.clone();
                let token = self.token.token(&comp).await?;
                let secs = self.timeouts.local_reset_secs;
                let insecure = self.insecure;
                let ca_cert_pem = self.ca_cert_pem.clone();
                let resolver = self.base_resolver.clone();
                let url_slot = self.server_url.clone();
                set.spawn(async move {
                    let result = ecu::restart_and_verify(
                        &url,
                        &paths,
                        &comp,
                        gw.as_deref(),
                        secs,
                        &token,
                        insecure,
                        ca_cert_pem.as_deref(),
                        resolver.as_deref().map(|r| (r, &*url_slot)),
                    )
                    .await;
                    (comp, result)
                });
            }
            collect_results(&mut set, ecus, EcuState::Activated, &mut first_err).await;
        }

        // 4. RequiresEcuReset: one coalesced node restart, then verify each
        //    staged component rebooted-and-ready via /status (boot_id changed).
        for (gateway_id, comps) in by_ecu {
            // Capture each component's heartbeat boot_id BEFORE the reboot — a
            // *changed* boot_id afterwards proves a fresh guest lifetime (the
            // reboot took effect). Absent for offline/non-heartbeat components →
            // wait_activated falls back to the observed server down→up.
            let mut baselines: BTreeMap<String, Option<u32>> = BTreeMap::new();
            // ALSO capture the NODE boot_id baseline per component (the MM stamps
            // the same node nonce on every component's status). A changed
            // node_boot_id after the reboot is the unmissable witness for
            // no-heartbeat components (host-os) — see ecu::wait_activated.
            let mut node_baselines: BTreeMap<String, Option<String>> = BTreeMap::new();
            for (comp_id, _) in &comps {
                let token = self.token.token(comp_id).await?;
                baselines.insert(
                    comp_id.clone(),
                    ecu::read_boot_id(
                        &self.server_url(),
                        &paths,
                        comp_id,
                        &token,
                        self.insecure,
                        self.ca_cert_pem.as_deref(),
                    )
                    .await,
                );
                node_baselines.insert(
                    comp_id.clone(),
                    ecu::read_node_boot_id(
                        &self.server_url(),
                        &paths,
                        comp_id,
                        &token,
                        self.insecure,
                        self.ca_cert_pem.as_deref(),
                    )
                    .await,
                );
            }
            for (comp_id, _) in &comps {
                if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp_id) {
                    s.state = EcuState::AwaitingSystemReboot;
                }
            }
            info!(
                gateway = ?gateway_id,
                components = ?comps.iter().map(|(c, _)| c).collect::<Vec<_>>(),
                "issuing ECU-level restart (coalesced for RequiresEcuReset)"
            );
            let restart_key = gateway_id.as_deref().unwrap_or("");
            let restart = match self.sovd_client(restart_key).await {
                Ok(client) => client
                    .system_restart(gateway_id.as_deref(), "hard")
                    .await
                    .map_err(|e| EngineError::FlashFailed {
                        component: comps.first().map(|(c, _)| c.clone()).unwrap_or_default(),
                        message: format!("ECU restart: {e}"),
                    }),
                Err(e) => Err(e),
            };
            if let Err(err) = restart {
                error!(error = %err, "ECU-level restart failed — staged components remain unactivated");
                for (comp_id, _) in &comps {
                    if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp_id) {
                        s.state = EcuState::Failed;
                        s.error = Some(format!("{err}"));
                    }
                }
                if first_err.is_none() {
                    first_err = Some(err);
                }
                continue;
            }

            // Verify each staged component rebooted-and-ready, concurrently so
            // all observe the node-down window together. A changed heartbeat
            // boot_id + status==ready ⇒ Activated (the reboot took effect and the
            // guest is healthy); `commit_all`'s node verdict then commits the
            // whole in-trial set at once (the update *session* is the commit
            // unit) — no per-component `/updates` session to re-attach (the
            // reboot wiped it).
            let mut set = tokio::task::JoinSet::new();
            for (comp_id, _update_id) in comps {
                let secs = self.timeouts.ecu_reset_activation_secs;
                // Post-202 token: the device is mid-respawn, so a *minting*
                // TokenSource (which reads the device boot_id to bind the token to
                // the current boot) can transiently fail at the connect level. That
                // is the reboot's down-window, NOT a fatal error — retry to a fresh
                // post-reboot token within the activation budget instead of aborting
                // the flash. (Field bug: this read PROPAGATED and killed the
                // campaign. The pre-restart baseline token can't be reused — it is
                // boot-bound and invalid once the boot moves.)
                let token = self.token_through_reboot(&comp_id, secs).await?;
                let url = self.server_url();
                let paths = paths.clone();
                let baseline = baselines.get(&comp_id).copied().flatten();
                let node_baseline = node_baselines.get(&comp_id).cloned().flatten();
                let insecure = self.insecure;
                let ca_cert_pem = self.ca_cert_pem.clone();
                let resolver = self.base_resolver.clone();
                let url_slot = self.server_url.clone();
                set.spawn(async move {
                    let result = ecu::wait_activated(
                        &url,
                        &paths,
                        &comp_id,
                        baseline,
                        node_baseline,
                        secs,
                        &token,
                        insecure,
                        ca_cert_pem.as_deref(),
                        // Staged (banked, awaiting-verdict) components: the new
                        // firmware must come back READY before the verdict.
                        ecu::WitnessKind::RebootAndReady,
                        resolver.as_deref().map(|r| (r, &*url_slot)),
                    )
                    .await;
                    (comp_id, result)
                });
            }
            collect_results(&mut set, ecus, EcuState::Activated, &mut first_err).await;
        }

        // 5. Reboot committed singleshot components that declared a reset_kind,
        //    then confirm the node is reachable again — no trial/verdict (the
        //    write is already committed; there is nothing to roll back).
        if !ss_local.is_empty() || !ss_by_ecu.is_empty() {
            info!(
                local = ss_local.len(),
                requires_ecu_reset = ss_by_ecu.values().map(|v| v.len()).sum::<usize>(),
                "rebooting committed singleshot components — new firmware and/or removals"
            );
        }
        for (comp, gw) in ss_local {
            let token = self.token.token(&comp).await?;
            // Use restart_and_verify (capture boot_id → restart → wait for a fresh
            // ready lifetime) rather than trigger + a bare reachability ping: the
            // ping returns on the still-alive pre-restart instance, letting the
            // next step race a not-yet-restarted component (same class of bug as
            // the node path above). restart_and_verify waits for the restart to be
            // WITNESSED before we proceed; a component with no lifetime id of its
            // own is proven by `ready` after the answered restart.
            let outcome = ecu::restart_and_verify(
                &self.server_url(),
                &paths,
                &comp,
                gw.as_deref(),
                self.timeouts.local_reset_secs,
                &token,
                self.insecure,
                self.ca_cert_pem.as_deref(),
                self.base_resolver
                    .as_deref()
                    .map(|r| (r, &*self.server_url)),
            )
            .await;
            if let Err(err) = outcome {
                if let Some(s) = ecus.iter_mut().find(|s| s.component_id == comp) {
                    s.state = EcuState::Failed;
                    s.error = Some(format!("{err}"));
                }
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        for (gateway_id, comps) in ss_by_ecu {
            info!(gateway = ?gateway_id, components = ?comps, "rebooting node for committed singleshot (RequiresEcuReset) — new firmware and/or removals");
            // Witness SELECTION (node_boot_id is node-wide, so any component of
            // the group can carry it): prefer a NON-Removal one — its readiness
            // proves more than the reboot alone. A Removal (disable) component was
            // just deactivated and never reports `ready` again, so an all-Removal
            // group is witnessed by the node reboot itself (WitnessKind::RebootOnly);
            // requiring `ready` there burned the whole activation budget, every run.
            let (witness, witness_kind) = match comps.iter().find(|c| {
                ecus.iter()
                    .any(|s| &s.component_id == *c && s.update_type != UpdateType::Removal)
            }) {
                Some(c) => (c.clone(), ecu::WitnessKind::RebootAndReady),
                None => (
                    comps.first().cloned().unwrap_or_default(),
                    ecu::WitnessKind::RebootOnly,
                ),
            };
            let outcome = self
                .restart_node_and_wait(gateway_id.as_deref(), &witness, witness_kind)
                .await;
            if let Err(err) = outcome {
                for comp_id in &comps {
                    if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp_id) {
                        s.state = EcuState::Failed;
                        s.error = Some(format!("{err}"));
                    }
                }
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }

        if let Some(e) = first_err {
            return Err(e);
        }
        info!("all ECUs reset");
        Ok(())
    }

    /// Restart the node (or `gateway_id`'s ECU) once and wait until `witness`
    /// proves the new boot per `kind`.
    ///
    /// Witness the reboot, don't just ping. `system_restart` is async — it
    /// returns 202 while the OLD node manager is still up, and the actual
    /// restart fires seconds later (esp. behind the reboot_host VM/loopback
    /// teardown). A bare reachability ping (`wait_reachable`) returns on that
    /// still-alive old instance, so the campaign races into the NEXT step,
    /// opens a /updates session, and the delayed restart then wipes the
    /// in-memory session → `prepare` 404 (reliably, on high-latency links).
    /// So: capture the node per-boot nonce BEFORE the restart, then wait for
    /// it to CHANGE (+ status ready, per `kind`) via wait_activated — the same
    /// reboot-witnessed converge the banked/trial path uses. The caller only
    /// goes on once the node is genuinely back on a fresh boot.
    async fn restart_node_and_wait(
        &self,
        gateway_id: Option<&str>,
        witness: &str,
        kind: ecu::WitnessKind,
    ) -> Result<(), EngineError> {
        let paths = self.paths().await?;
        let witness_token = self.token.token(witness).await.unwrap_or_default();
        // Capture BOTH baselines before the restart (mirror the banked path):
        // the node per-boot nonce (the unmissable no-heartbeat witness) AND the
        // witness component's heartbeat boot_id if it has one. With the
        // fail-closed `wait_activated`, hard-coding `None` here would leave the
        // reboot unwitnessed unless node_boot_id/down→up fired — so pass the
        // heartbeat baseline too and require a REAL witness.
        let hb_baseline = ecu::read_boot_id(
            &self.server_url(),
            &paths,
            witness,
            &witness_token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )
        .await;
        let node_baseline = ecu::read_node_boot_id(
            &self.server_url(),
            &paths,
            witness,
            &witness_token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )
        .await;
        let client = self.sovd_client(gateway_id.unwrap_or("")).await?;
        match client.system_restart(gateway_id, "hard").await {
            Ok(()) => {}
            // The device reboots kernel-direct, so when the reboot wins the
            // race the connection dies before the response flushes. That is
            // the reboot HAPPENING, not a failure — carry on to the witness
            // poll, which stays the arbiter (a node that never comes back
            // rotated still fails on the activation deadline). An answer we
            // actually received (4xx/5xx) is a real refusal and stays fatal.
            Err(e) if ecu::is_connect_level(&e) => {
                info!(
                    gateway = ?gateway_id,
                    error = %e,
                    "restart request did not return — node likely rebooted mid-request; \
                     verifying via boot-id witness"
                );
            }
            Err(e) => {
                return Err(EngineError::FlashFailed {
                    component: witness.to_string(),
                    message: format!("ECU restart: {e}"),
                })
            }
        }
        ecu::wait_activated(
            &self.server_url(),
            &paths,
            witness,
            hb_baseline,
            node_baseline,
            self.timeouts.ecu_reset_activation_secs,
            &witness_token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
            kind,
            self.base_resolver
                .as_deref()
                .map(|r| (r, &*self.server_url)),
        )
        .await
    }

    /// Issue the node-level **commit** verdict directly: commit every component
    /// currently in trial on the node, in ONE call (the update *session* is the
    /// commit unit). The device resolves the in-trial set from NV, so this is
    /// reboot-safe and needs no per-component `/updates` session — it is how a
    /// node-reboot step finalizes. Used by `commit_all`'s node path and exposed
    /// for the manual `commit-trials` verb (no component list required).
    pub async fn commit_node_trials(&self) -> Result<(), EngineError> {
        // Manual `commit-trials` verb: no component list, so the verdict is correlated
        // (nonce / unique execution id) and its completed status enforced, but no
        // per-component content is checked. An old constant-id device that cannot be
        // correlated (and has no `expected` set to content-match) is refused.
        self.commit_node_trials_for(&[]).await
    }

    /// [`commit_node_trials`](Self::commit_node_trials) with the components the
    /// caller expects the verdict to have committed — they must appear in the
    /// record's `committed` set (else a verdict that acted on a stale/empty
    /// in-trial set would pass). Empty ⇒ correlation + completed status only, and an
    /// uncorrelated old-device response has nothing to exact-match, so it is refused.
    async fn commit_node_trials_for(&self, expected: &[String]) -> Result<(), EngineError> {
        let token = self.token.token("").await?;
        let paths = self.paths().await?;
        ecu::commit_node_trials(
            &self.server_url(),
            &paths,
            expected,
            &token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )
        .await
    }

    /// Issue the node-level **rollback** verdict directly — see
    /// [`commit_node_trials`](Self::commit_node_trials). On `/v1` a rollback that
    /// leaves the node owing a restart is followed by that restart — see
    /// [`with_rollback_restart`](Self::with_rollback_restart).
    pub async fn rollback_node_trials(&self) -> Result<(), EngineError> {
        self.rollback_node_trials_for(&[]).await?;
        self.restart_owed_after_rollback(None).await
    }

    /// Whether the node owes a restart because of a rollback: on `/v1` the node
    /// update state reads `RebootPending` for reason `rollback` until the node
    /// boots again. A device that does not serve the state (404) owes none:
    /// false. The legacy tree has no such state: false, without a request.
    pub async fn rollback_restart_owed(&self) -> Result<bool, EngineError> {
        if !self.is_v1() {
            return Ok(false);
        }
        Ok(self
            .node_update_state()
            .await?
            .is_some_and(|s| s.rollback_restart_owed()))
    }

    /// The node update state (`x-update-state`), read with the node's token;
    /// `None` on a device that does not serve it (404), which owes no restart.
    async fn node_update_state(&self) -> Result<Option<ecu::NodeUpdateStateProbe>, EngineError> {
        let token = self.token.token("").await?;
        let paths = self.paths().await?;
        ecu::read_node_update_state_if_served(
            &self.server_url(),
            &paths,
            &token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )
        .await
    }

    /// After a successful node rollback on `/v1`: the rolled-back members keep
    /// running until the node boots again, so when the node says it owes that
    /// restart, restart it once and wait for the new boot (unless the caller
    /// keeps the restart — see [`with_rollback_restart`](Self::with_rollback_restart)).
    /// The first member the state names is the witness. An error here says the
    /// rollback itself was done.
    async fn restart_owed_after_rollback(
        &self,
        gateway_id: Option<&str>,
    ) -> Result<(), EngineError> {
        if !self.is_v1() {
            return Ok(());
        }
        let done = |what: &str, e: EngineError| EngineError::FlashFailed {
            component: "node".to_string(),
            message: format!("rolled back; {what}: {e}"),
        };
        let state = self
            .node_update_state()
            .await
            .map_err(|e| done("update state unreadable", e))?;
        let Some(state) = state.filter(|s| s.rollback_restart_owed()) else {
            return Ok(());
        };
        if !self.rollback_restart {
            info!("rollback owes a node restart — left to the caller");
            return Ok(());
        }
        // Waiting on no member would only run out the activation budget.
        let Some(witness) = state.components.first() else {
            return Err(EngineError::FlashFailed {
                component: "node".to_string(),
                message: "rolled back; restart owed but the update state names no member".into(),
            });
        };
        info!(gateway = ?gateway_id, witness = %witness, "rollback owes a node restart — restarting the node");
        self.restart_node_and_wait(gateway_id, witness, ecu::WitnessKind::RebootAndReady)
            .await
            .map_err(|e| done("node restart", e))
    }

    /// [`rollback_node_trials`](Self::rollback_node_trials) with the components the
    /// caller expects in the record's `rolled_back` set.
    async fn rollback_node_trials_for(&self, expected: &[String]) -> Result<(), EngineError> {
        let token = self.token.token("").await?;
        let paths = self.paths().await?;
        ecu::rollback_node_trials(
            &self.server_url(),
            &paths,
            expected,
            &token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )
        .await
    }

    /// Commit all activated firmware components — makes the trial permanent.
    ///
    /// On the legacy tree's node-reboot path (`force_ecu_reset`), the
    /// per-component `/updates` sessions were destroyed by the reboot, and the
    /// orchestrator must never commit a single component anyway — the update
    /// *session* is the commit unit. So ONE node-level verdict commits every
    /// in-trial component at once (resolved from NV by the device). The
    /// per-component path stays for local resets, where the paused execute task
    /// is still alive to release.
    ///
    /// On `/v1` commit is a node operation, never a component's: ONE node commit
    /// settles every activated update awaiting a verdict, whatever its kind (see
    /// [`split_for_verdict`](Self::split_for_verdict)).
    pub async fn commit_all(&self, ecus: &mut [EcuStatus]) -> Result<(), EngineError> {
        let to_commit = self.awaiting_verdict(ecus);

        if to_commit.is_empty() {
            return Ok(());
        }

        let (node, own) = self.split_for_verdict(to_commit);
        if !node.is_empty() {
            info!(ecus = node.len(), "committing (node-level verdict)");
            let expected: Vec<String> = node.iter().map(|(c, _, _)| c.clone()).collect();
            self.commit_node_trials_for(&expected).await?;
            for (comp, _, _) in &node {
                if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp) {
                    s.state = EcuState::Committed;
                }
            }
            info!("commit complete (node-level)");
        }
        if own.is_empty() {
            return Ok(());
        }

        info!(ecus = own.len(), "committing");
        for (comp, gw, update_id) in &own {
            info!(component = %comp, "committing");
            self.commit_one(comp, gw.as_deref(), update_id).await?;
            if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp) {
                s.state = EcuState::Committed;
            }
        }
        info!("commit complete");
        Ok(())
    }

    /// Rollback all activated firmware components — reverts to the prior bank.
    ///
    /// Same node-reboot vs local-reset split as [`commit_all`] on the legacy
    /// tree: on `force_ecu_reset` a single node-level verdict rolls back the whole
    /// in-trial set; otherwise the per-component path releases each live task.
    /// On `/v1` ONE node rollback, as in [`commit_all`], followed by the node
    /// restart the rollback owes, if any (see
    /// [`with_rollback_restart`](Self::with_rollback_restart)); the members read
    /// `RolledBack` before that restart, also when it fails.
    pub async fn rollback_all(&self, ecus: &mut [EcuStatus]) -> Result<(), EngineError> {
        let to_rollback = self.awaiting_verdict(ecus);

        if to_rollback.is_empty() {
            return Ok(());
        }

        let (node, own) = self.split_for_verdict(to_rollback);
        if !node.is_empty() {
            warn!(ecus = node.len(), "rolling back (node-level verdict)");
            let expected: Vec<String> = node.iter().map(|(c, _, _)| c.clone()).collect();
            self.rollback_node_trials_for(&expected).await?;
            for (comp, _, _) in &node {
                if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp) {
                    s.state = EcuState::RolledBack;
                }
            }
            let gateway_id = node.iter().find_map(|(_, gw, _)| gw.as_deref());
            self.restart_owed_after_rollback(gateway_id).await?;
        }
        let to_rollback = own;
        if to_rollback.is_empty() {
            return Ok(());
        }

        warn!(ecus = to_rollback.len(), "rolling back");
        for (comp, gw, update_id) in &to_rollback {
            warn!(component = %comp, "rolling back");
            match self.rollback_one(comp, gw.as_deref(), update_id).await {
                Ok(()) => {
                    if let Some(s) = ecus.iter_mut().find(|s| &s.component_id == comp) {
                        s.state = EcuState::RolledBack;
                    }
                    info!(component = %comp, "rolled back");
                }
                Err(e) => error!(component = %comp, error = %e, "rollback failed"),
            }
        }
        Ok(())
    }

    /// Convenience for automated drivers: guard → stage → reset → commit.
    /// Manual drivers (e.g. rig's CLI, campaign-cli's `--no-commit`) call the
    /// phase methods individually and own the trial-health decision.
    pub async fn run(&self, plan: FlashPlan) -> Result<CampaignReport, EngineError> {
        self.guard(&plan).await?;
        let mut ecus = self.stage_all(&plan).await?;
        self.reset_all(&mut ecus).await?;
        self.commit_all(&mut ecus).await?;
        Ok(CampaignReport { ecus })
    }

    /// Run a multi-step campaign on **one committed baseline**: for each step in
    /// order, `guard → stage → reset → health-gate → commit | rollback + abort`.
    /// A healthy step commits its trial (unless `no_commit`) so the next step
    /// builds on a committed baseline; an unhealthy step rolls its trial back and
    /// **aborts the chain** (returns [`EngineError::CampaignAborted`]) — never
    /// proceed on a bad baseline. `health` is the injected gate (default
    /// [`CameUp`]); each step's `force_ecu_reset` sets its activation mode (a
    /// banked group = one coalesced node reboot). `no_commit` leaves healthy
    /// banked steps in trial (`Activated`) for a manual verdict.
    ///
    /// This is the shared per-step lifecycle both front-ends use: the campaign and
    /// the rig produce the ordered steps + supply a token / health probe; the loop
    /// lives here, once.
    pub async fn run_campaign(
        &self,
        steps: Vec<CampaignStep>,
        health: &dyn HealthCheck,
        no_commit: bool,
    ) -> Result<CampaignReport, EngineError> {
        let mut committed: Vec<EcuStatus> = Vec::new();
        for (idx, step) in steps.into_iter().enumerate() {
            // Each step activates in its own mode — a banked group coalesces into
            // one node reboot — so reconfigure force per step (cheap clone; shares
            // the token Arc).
            let eng = self.clone().with_force_ecu_reset(step.force_ecu_reset);
            let plan = FlashPlan { jobs: step.jobs };
            eng.guard(&plan).await?;
            let mut ecus = eng.stage_all(&plan).await?;
            eng.reset_all(&mut ecus).await?;

            if !health.is_healthy(&ecus).await? {
                // Unhealthy: roll this step's trial back, then abort — don't commit
                // a bad baseline, and don't run later steps on top of it.
                warn!(
                    step = idx,
                    "campaign step unhealthy after reset — rolling back + aborting"
                );
                if let Err(e) = eng.rollback_all(&mut ecus).await {
                    warn!(step = idx, error = %e, "rollback of unhealthy step also failed");
                }
                return Err(EngineError::CampaignAborted {
                    step: idx,
                    reason: "system did not come up healthy after reset".to_string(),
                });
            }

            if !no_commit {
                eng.commit_all(&mut ecus).await?;
            }
            committed.extend(ecus);
        }
        Ok(CampaignReport { ecus: committed })
    }

    // --- internals ---------------------------------------------------------

    /// Commit one component — pure SOVD (attach + x-update-commit). The driver
    /// re-unlocks (UDS) before calling, if its security model needs it.
    async fn commit_one(
        &self,
        component_id: &str,
        gateway_id: Option<&str>,
        update_id: &str,
    ) -> Result<(), EngineError> {
        let token = self.token.token(component_id).await?;
        let paths = self.paths().await?;
        let flash_client = ecu::build_flash_client(
            &self.server_url(),
            &paths,
            component_id,
            gateway_id,
            &token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )?;
        flash_client
            .attach(update_id)
            .await
            .map_err(|e| EngineError::FlashFailed {
                component: component_id.to_string(),
                message: format!("attach: {e}"),
            })?;
        let body = match flash_client.spec_x_update_commit().await {
            // Transitional, legacy tree only: hosts before the x-update verbs (SOVDd
            // < v0.1.2) answer 404 here; remove with the x-ota retirement. On `/v1`
            // the 404 is the answer.
            #[cfg(feature = "dialect-legacy")]
            Err(sovd_client::FlashError::Server { status: 404, .. }) if !paths.is_v1() => {
                flash_client.spec_commit().await
            }
            other => other,
        }
        .map_err(|e| EngineError::FlashFailed {
            component: component_id.to_string(),
            message: format!("x-update-commit: {e}"),
        })?;
        // The verdict polls until the execute phase is *terminal* — but "terminal"
        // includes `failed`, which the poll returns as Ok(body). A bare terminal
        // is not success: require the verdict to have actually completed. (The
        // §7.14 execution-record correlation + `result` fields validated on the node
        // path are NOT part of the spec `UpdateStatusBody`; `status` is the
        // strongest check this per-component spec wire exposes.)
        if body.status != "completed" {
            return Err(EngineError::FlashFailed {
                component: component_id.to_string(),
                message: format!(
                    "x-update-commit ended at {}/{}{}",
                    body.phase,
                    body.status,
                    body.error
                        .map(|e| format!(": {}", e.message))
                        .unwrap_or_default()
                ),
            });
        }
        Ok(())
    }

    /// Rollback one component — pure SOVD (attach + x-update-rollback).
    async fn rollback_one(
        &self,
        component_id: &str,
        gateway_id: Option<&str>,
        update_id: &str,
    ) -> Result<(), EngineError> {
        let token = self.token.token(component_id).await?;
        let paths = self.paths().await?;
        let flash_client = ecu::build_flash_client(
            &self.server_url(),
            &paths,
            component_id,
            gateway_id,
            &token,
            self.insecure,
            self.ca_cert_pem.as_deref(),
        )?;
        flash_client
            .attach(update_id)
            .await
            .map_err(|e| EngineError::FlashFailed {
                component: component_id.to_string(),
                message: format!("attach: {e}"),
            })?;
        match flash_client.spec_x_update_rollback().await {
            // Transitional, legacy tree only: hosts before the x-update verbs (SOVDd
            // < v0.1.2) answer 404 here; remove with the x-ota retirement. On `/v1`
            // the 404 is the answer.
            #[cfg(feature = "dialect-legacy")]
            Err(sovd_client::FlashError::Server { status: 404, .. }) if !paths.is_v1() => {
                flash_client.spec_rollback().await
            }
            other => other,
        }
        .map(|_| ())
        .map_err(|e| EngineError::FlashFailed {
            component: component_id.to_string(),
            message: format!("x-update-rollback: {e}"),
        })
    }

    /// Abort the prepared (never executed) updates of `jobs` — `prepared[k]`
    /// belongs to `jobs[k]`. Best effort, each failure warned.
    async fn abort_prepared(&self, jobs: &[FlashJob], prepared: &[ecu::PreparedUpdate]) {
        let Ok(paths) = self.paths().await else {
            return;
        };
        for (job, update) in jobs.iter().zip(prepared) {
            let comp = &job.component_id;
            let token = match self.token.token(comp).await {
                Ok(token) => token,
                Err(e) => {
                    warn!(component = %comp, error = %e, "abort skipped — no token");
                    continue;
                }
            };
            info!(component = %comp, update_id = %update.update_id, "aborting unarmed update");
            ecu::abort_or_warn(
                &self.server_url(),
                &paths,
                comp,
                job.gateway_id.as_deref(),
                &update.update_id,
                &token,
                self.insecure,
                self.ca_cert_pem.as_deref(),
            )
            .await;
        }
    }

    /// Roll back the executed (armed) components after a later execute failed.
    ///
    /// On `/v1` by ONE node rollback (the device covers members staged but not yet
    /// restarted); on the legacy tree each by its own rollback. `failed` is the
    /// update whose execute failed: a node rollback refused (409) while it is still
    /// executing is sent again once it has left its execute.
    async fn rollback_staged(
        &self,
        staged: &[String],
        statuses: &mut [EcuStatus],
        failed: Option<(&str, Option<&str>, String)>,
    ) {
        if staged.is_empty() {
            return;
        }
        warn!(count = staged.len(), "rolling back staged ECUs");
        if self.is_v1() {
            match self.rollback_node_after_execute(staged, failed).await {
                Ok(()) => {
                    for rc in staged {
                        if let Some(s) = statuses.iter_mut().find(|s| &s.component_id == rc) {
                            s.state = EcuState::RolledBack;
                        }
                    }
                }
                Err(re) => warn!(components = ?staged, error = %re, "node rollback failed"),
            }
            return;
        }
        for rc in staged {
            let (gw, update_id) = statuses
                .iter()
                .find(|s| &s.component_id == rc)
                .map(|s| (s.gateway_id.clone(), s.update_id.clone()))
                .unwrap_or((None, None));
            let Some(update_id) = update_id else {
                warn!(component = %rc, "rollback skipped — no update_id");
                continue;
            };
            match self.rollback_one(rc, gw.as_deref(), &update_id).await {
                Ok(()) => {
                    if let Some(s) = statuses.iter_mut().find(|s| &s.component_id == rc) {
                        s.state = EcuState::RolledBack;
                    }
                }
                Err(re) => warn!(component = %rc, error = %re, "rollback failed"),
            }
        }
    }

    /// `/v1`: the node rollback of `expected` after an execute failure. A 409 while
    /// `failed` (the update whose execute failed) is still in the middle of
    /// its execute is the device's "retry once it waits for a verdict": wait for it
    /// to leave its execute, then send the rollback once more. Any other refusal is
    /// the error.
    async fn rollback_node_after_execute(
        &self,
        expected: &[String],
        failed: Option<(&str, Option<&str>, String)>,
    ) -> Result<(), EngineError> {
        let token = self.token.token("").await?;
        let paths = self.paths().await?;
        let (url, ca) = (self.server_url(), self.ca_cert_pem.as_deref());
        let refused = match ecu::rollback_node_trials_answer(
            &url,
            &paths,
            expected,
            &token,
            self.insecure,
            ca,
        )
        .await?
        {
            Ok(()) => return Ok(()),
            Err(refused) => refused,
        };
        if refused.status == reqwest::StatusCode::CONFLICT {
            if let Some((comp, gw, update_id)) = failed {
                let comp_token = self.token.token(comp).await?;
                let waited = ecu::wait_out_execute(
                    &url,
                    &paths,
                    comp,
                    gw,
                    &update_id,
                    &comp_token,
                    self.insecure,
                    ca,
                )
                .await?;
                if waited {
                    info!(component = %comp, "update left its execute — node rollback again");
                    return self.rollback_node_trials_for(expected).await;
                }
            }
        }
        Err(refused.into())
    }

    /// The activated updates a verdict settles: firmware in trial, and on `/v1`
    /// any update that waits for one (see `stage_all`).
    fn awaiting_verdict(&self, ecus: &[EcuStatus]) -> Vec<Verdictable> {
        let v1 = self.is_v1();
        ecus.iter()
            .filter(|e| {
                e.state == EcuState::Activated && (e.update_type == UpdateType::Firmware || v1)
            })
            .filter_map(|e| {
                e.update_id
                    .clone()
                    .map(|id| (e.component_id.clone(), e.gateway_id.clone(), id))
            })
            .collect()
    }

    /// Split updates into those the node operation settles and those settled by
    /// their own verdict. On `/v1` all go to the node: commit and rollback are node
    /// operations, one verdict per step. On the legacy tree by `force_ecu_reset`
    /// (all one way).
    fn split_for_verdict(&self, updates: Vec<Verdictable>) -> (Vec<Verdictable>, Vec<Verdictable>) {
        if self.is_v1() || self.force_ecu_reset {
            (updates, Vec::new())
        } else {
            (Vec::new(), updates)
        }
    }

    /// Whether the engine speaks `/v1` — from the dialect, without discovery.
    fn is_v1(&self) -> bool {
        dialect_is_v1(self.dialect)
    }

    /// Read a component's `reset_kind` from the stable `x-ota-update-mode`
    /// capability — available without a live update (unlike the per-update
    /// `/updates` status that `fetch_reset_kind` reads). Unknown / unreported /
    /// unreachable → `None` (no reboot).
    /// The component's declared reset kind, off the stable `x-ota-update-mode`
    /// data param. `None` = the probe FAILED (client/read/parse — each logged);
    /// the caller picks the safe default. A device legitimately declaring "no
    /// reset needed" comes back as `Some(ResetKind::None)` — the two must not
    /// be conflated (a silent fallback here once skipped the RT/M7 reboot).
    async fn component_reset_kind(&self, comp: &str) -> Option<sovd_core::ResetKind> {
        let client = match self.sovd_client(comp).await {
            Ok(c) => c,
            Err(e) => {
                warn!(component = %comp, error = %e, "update-mode probe: no SOVD client/token");
                return None;
            }
        };
        let resp = match client.read_data(comp, "x-ota-update-mode").await {
            Ok(r) => r,
            Err(e) => {
                warn!(component = %comp, error = %e, "update-mode probe: read failed");
                return None;
            }
        };
        match serde_json::from_value::<UpdateModeProbe>(resp.value) {
            Ok(mode) => Some(match mode.reset_kind.as_str() {
                "requires_ecu_reset" => sovd_core::ResetKind::RequiresEcuReset,
                "local" => sovd_core::ResetKind::Local,
                _ => sovd_core::ResetKind::None,
            }),
            Err(e) => {
                warn!(component = %comp, error = %e, "update-mode probe: unparseable payload");
                None
            }
        }
    }

    /// Acquire `component_id`'s token, tolerating the device being transiently
    /// unreachable — used ONLY on the witness path AFTER a restart 202. A minting
    /// [`TokenSource`](crate::TokenSource) reads the device boot_id to bind the
    /// token to the current boot; mid-respawn that read fails, which is the
    /// reboot's down-window, NOT a fatal campaign error (the field abort this
    /// guards). The token error is opaque, so ANY failure is retried within
    /// `budget_secs` — by reset time staging has already minted tokens
    /// successfully, so a failure here is the reboot window, not a config error.
    /// Returns a FRESH post-reboot token once the node answers; only the deadline
    /// surfaces the failure. Tokens minted BEFORE the restart stay fatal-on-error
    /// (the device must be up to stage) and are never reused here — they are
    /// boot-bound and rejected once the boot moves.
    async fn token_through_reboot(
        &self,
        component_id: &str,
        budget_secs: u64,
    ) -> Result<String, EngineError> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(budget_secs);
        loop {
            match self.token.token(component_id).await {
                Ok(token) => return Ok(token),
                // A config error, not the reboot window: no retry.
                Err(e @ EngineError::PlainHttpToken { .. }) => return Err(e),
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                    warn!(
                        component = %component_id,
                        error = %e,
                        "token unavailable (device likely mid-reboot) — retrying within the activation budget"
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
        }
    }

    /// Build a base-URL `SovdClient` for `key` (a component or gateway id) on the
    /// engine's paths, bearing that key's token when non-empty. Used for
    /// entity-root restart and the update-mode guard.
    async fn sovd_client(&self, key: &str) -> Result<SovdClient, EngineError> {
        let paths = self.paths().await?;
        Ok(self.unresolved_client(key).await?.with_paths(paths))
    }

    /// [`sovd_client`](Self::sovd_client) before the paths are known — for the
    /// node discovery only.
    async fn unresolved_client(&self, key: &str) -> Result<SovdClient, EngineError> {
        let token = self.token.token(key).await?;
        let ca = self.ca_cert_pem.as_deref();
        let client = if token.is_empty() {
            SovdClient::new_verifying(&self.server_url(), self.insecure, ca)
        } else {
            SovdClient::with_bearer_token_verifying(&self.server_url(), &token, self.insecure, ca)
        };
        client.map_err(|e| EngineError::Sovd {
            component: key.to_string(),
            message: format!("sovd client: {e}"),
        })
    }

    /// The device's path map for the engine's dialect, resolved at most once per
    /// engine (see [`with_dialect`](Self::with_dialect)).
    async fn paths(&self) -> Result<Paths, EngineError> {
        self.paths
            .get_or_try_init(|| async {
                match self.dialect {
                    #[cfg(feature = "dialect-legacy")]
                    Dialect::Legacy => Ok(Paths::legacy()),
                    #[cfg(feature = "dialect-v1")]
                    Dialect::V1 => {
                        // Node-level, like the node verdict: the node's token.
                        let node = self
                            .unresolved_client("")
                            .await?
                            .discover_node()
                            .await
                            .map_err(|e| EngineError::Sovd {
                                component: String::new(),
                                message: format!("node discovery: {e}"),
                            })?;
                        info!(node = ?node, "SOVD node discovered");
                        Ok(Paths::v1(node))
                    }
                }
            })
            .await
            .cloned()
    }
}

/// Whether `dialect` is the `/v1` tree.
fn dialect_is_v1(dialect: Dialect) -> bool {
    match dialect {
        #[cfg(feature = "dialect-v1")]
        Dialect::V1 => true,
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

/// The engine's one token choke point: the caller's source, refusing a
/// non-empty token on `/v1` while the current base is plain http to a
/// non-loopback host (see [`FlashEngine::with_dialect`]). Shares the engine's
/// `server_url`, so a base re-resolved to https is seen at once.
struct GuardedTokens {
    inner: Arc<dyn TokenSource>,
    server_url: Arc<RwLock<String>>,
    v1: bool,
}

#[async_trait::async_trait]
impl TokenSource for GuardedTokens {
    async fn token(&self, component_id: &str) -> Result<String, EngineError> {
        let token = self.inner.token(component_id).await?;
        if token.is_empty() || !self.v1 {
            return Ok(token);
        }
        let base = self.server_url.read().unwrap().clone();
        if is_plain_http_off_host(&base) {
            return Err(EngineError::PlainHttpToken { base });
        }
        Ok(token)
    }
}

/// `base` is `http://` to a host other than loopback. An unparseable base is
/// left to the client, which rejects it.
fn is_plain_http_off_host(base: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(base) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    // The parser lowercases the host and brackets an IPv6 literal.
    let host = url.host_str().unwrap_or_default();
    let ip = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host == "localhost"
        || ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !loopback
}

/// Drain a JoinSet of `(component_id, Result)` tuples, updating each
/// component's `EcuStatus` and surfacing the first error seen.
async fn collect_results(
    set: &mut tokio::task::JoinSet<(String, Result<(), EngineError>)>,
    ecus: &mut [EcuStatus],
    on_success: EcuState,
    first_err: &mut Option<EngineError>,
) {
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((comp, Ok(()))) => {
                if let Some(s) = ecus.iter_mut().find(|s| s.component_id == comp) {
                    s.state = on_success.clone();
                }
            }
            Ok((comp, Err(e))) => {
                error!(component = %comp, error = %e, "ECU activation failed");
                if let Some(s) = ecus.iter_mut().find(|s| s.component_id == comp) {
                    s.state = EcuState::Failed;
                    s.error = Some(format!("{e}"));
                }
                if first_err.is_none() {
                    *first_err = Some(e);
                }
            }
            Err(join_err) => {
                error!(error = %join_err, "ECU activation task panicked");
                if first_err.is_none() {
                    *first_err = Some(EngineError::Internal(format!("task panic: {join_err}")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// The verdict futures are spawned onto multi-threaded runtimes by callers:
    /// they must stay `Send` in every dialect build.
    fn verdict_futures_are_send(engine: &super::FlashEngine, ecus: &mut [super::EcuStatus]) {
        fn is_send<T: Send>(_: T) {}
        is_send(engine.commit_node_trials());
        is_send(engine.rollback_node_trials());
        is_send(engine.commit_all(ecus));
    }
    const _: fn(&super::FlashEngine, &mut [super::EcuStatus]) = verdict_futures_are_send;

    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn engine_with(token: Arc<dyn TokenSource>) -> FlashEngine {
        FlashEngine::new(
            "http://127.0.0.1:0",
            token,
            Vec::new(),
            EngineTimeouts::default(),
            false,
            None,
        )
    }

    /// A minting TokenSource that fails its first `fail_n` calls (the device
    /// unreachable mid-respawn — the field error was a boot-id GET that could not
    /// connect), then mints a token once the node answers.
    struct FlakyToken {
        calls: AtomicU32,
        fail_n: u32,
    }
    #[async_trait::async_trait]
    impl TokenSource for FlakyToken {
        async fn token(&self, _component_id: &str) -> Result<String, EngineError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_n {
                Err(EngineError::Internal(
                    "read boot id from https://dev/vehicle/v1/status/x-boot-id: \
                     error sending request"
                        .into(),
                ))
            } else {
                Ok("fresh-post-reboot-token".into())
            }
        }
    }

    struct AlwaysFail;
    #[async_trait::async_trait]
    impl TokenSource for AlwaysFail {
        async fn token(&self, _component_id: &str) -> Result<String, EngineError> {
            Err(EngineError::Internal(
                "read boot id: error sending request".into(),
            ))
        }
    }

    // A post-202 token read that fails while the device is mid-reboot must NOT
    // abort the flash — retry through the down-window and return the FRESH token
    // once the node answers.
    #[tokio::test(start_paused = true)]
    async fn token_through_reboot_recovers_after_transient_failure() {
        let src = Arc::new(FlakyToken {
            calls: AtomicU32::new(0),
            fail_n: 3,
        });
        let eng = engine_with(src.clone());
        let token = eng.token_through_reboot("vm1", 300).await.unwrap();
        assert_eq!(token, "fresh-post-reboot-token");
        assert!(
            src.calls.load(Ordering::SeqCst) >= 4,
            "should have retried through the down-window"
        );
    }

    // A device that never comes back ends the wait at the DEADLINE with the token
    // error — bounded, never a hang and never an immediate abort.
    #[tokio::test(start_paused = true)]
    async fn token_through_reboot_errors_at_deadline_not_immediately() {
        let eng = engine_with(Arc::new(AlwaysFail));
        let err = eng.token_through_reboot("vm1", 10).await.unwrap_err();
        assert!(matches!(err, EngineError::Internal(_)), "got: {err:?}");
    }

    fn engine_at(base: &str, token: Arc<dyn TokenSource>, dialect: Dialect) -> FlashEngine {
        FlashEngine::new(
            base,
            token,
            Vec::new(),
            EngineTimeouts::default(),
            false,
            None,
        )
        .with_dialect(dialect)
    }

    fn static_token() -> Arc<dyn TokenSource> {
        Arc::new(crate::types::StaticToken("x".into()))
    }

    // On /v1 a bearer token never goes to a plain-http remote base: the token
    // request fails, so no client (and no request) is ever built carrying it.
    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn v1_refuses_token_over_plain_http_to_remote_host() {
        let eng = engine_at("http://192.0.2.1:4000", static_token(), Dialect::V1);
        let err = eng.token.token("vm1").await.unwrap_err();
        assert!(
            matches!(&err, EngineError::PlainHttpToken { base } if base == "http://192.0.2.1:4000"),
            "got: {err:?}"
        );
        let err = eng.unresolved_client("vm1").await.err().unwrap();
        assert!(
            matches!(err, EngineError::PlainHttpToken { .. }),
            "got: {err:?}"
        );
    }

    #[cfg(feature = "dialect-legacy")]
    #[tokio::test]
    async fn legacy_sends_token_over_plain_http() {
        let eng = engine_at("http://192.0.2.1:4000", static_token(), Dialect::Legacy);
        assert_eq!(eng.token.token("vm1").await.unwrap(), "x");
    }

    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn v1_sends_token_over_plain_http_to_loopback() {
        for base in [
            "http://127.0.0.1:4000",
            "http://127.1.2.3:4000",
            "http://localhost:4000",
            "http://LOCALHOST:4000",
            "http://[::1]:4000",
        ] {
            let eng = engine_at(base, static_token(), Dialect::V1);
            assert_eq!(eng.token.token("vm1").await.unwrap(), "x", "base {base}");
        }
    }

    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn v1_sends_token_over_https() {
        let eng = engine_at("https://192.0.2.1", static_token(), Dialect::V1);
        assert_eq!(eng.token.token("vm1").await.unwrap(), "x");
    }

    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn v1_plain_http_without_auth_is_not_refused() {
        let eng = engine_at(
            "http://192.0.2.1:4000",
            Arc::new(crate::types::NoAuth),
            Dialect::V1,
        );
        assert_eq!(eng.token.token("vm1").await.unwrap(), "");
    }

    // The guard reads the engine's shared base: once a restart moves the device
    // to https (the resolver answer written to `server_url`), the same engine
    // hands the token out.
    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn v1_refusal_lifts_when_base_moves_to_https() {
        let eng = engine_at("http://192.0.2.1:4000", static_token(), Dialect::V1);
        assert!(eng.token.token("vm1").await.is_err());
        *eng.server_url.write().unwrap() = "https://192.0.2.1:4443".into();
        assert_eq!(eng.token.token("vm1").await.unwrap(), "x");
    }

    // The refusal is a configuration error, not the reboot window: no retry.
    #[cfg(feature = "dialect-v1")]
    #[tokio::test(start_paused = true)]
    async fn token_through_reboot_refuses_plain_http_at_once() {
        let eng = engine_at("http://192.0.2.1:4000", static_token(), Dialect::V1);
        let start = tokio::time::Instant::now();
        let err = eng.token_through_reboot("vm1", 300).await.unwrap_err();
        assert!(
            matches!(err, EngineError::PlainHttpToken { .. }),
            "got: {err:?}"
        );
        assert_eq!(tokio::time::Instant::now(), start, "must not wait");
    }
}

//! Per-ECU update primitives — inspect a SUIT manifest to pick the flow
//! (firmware flash vs application vs policy), drive the SOVD `/updates` wire,
//! and poll activation. Auth is a resolved bearer `token` (`""` ⇒ unauthed);
//! the caller ([`FlashEngine`](crate::FlashEngine)) owns the `TokenSource`.
//!
//! This module is the SOVD flash protocol only — it does **not** touch session
//! or security state. The driver unlocks the ECU (UDS) before staging.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;

use sovd_client::flash::{FlashClient, FlashConfig, FlashError, UpdateStatusBody};
use sovd_client::{OperationExecution, OperationStatus, Paths, SovdClient, SovdClientError};
use sovd_core::EntityStatus;
use sumo_crypto::RustCryptoBackend;
use sumo_onboard::Validator;
use tracing::{debug, info, warn};

use crate::engine::BaseResolver;
use crate::error::EngineError;
use crate::types::{FlashJob, PayloadSource, TokenSource, UpdateType};

/// What one `stage_all` run shares with the staging of each of its components.
pub(crate) struct StagingRun<'a> {
    /// The engine's token source: the node token for a node rollback.
    pub tokens: &'a dyn TokenSource,
    /// `/v1`: the run already rolled back the node's pending trial. One node
    /// rollback covers every member of the node transaction, so it is sent once.
    pub node_trial_rolled_back: bool,
}

/// Whether the device refused an update open because the component is still in
/// trial. There is no machine-readable discriminator for this refusal; the
/// device's message is all there is, so the match lives here, alone, to be
/// replaced once the device states it.
fn refused_as_in_trial(message: &str) -> bool {
    message.contains("trial mode")
}

/// Open a fresh `/updates` session. On the device's in-trial refusal, roll back
/// the pending trial and retry — but ONLY after `x-update-state` positively
/// confirms this component is genuinely mid-trial. The rollback is
/// destructive, so an unconfirmed state (phase not `Trial`, the component absent,
/// or an unreadable probe) must NOT trigger it: the refusal is surfaced with the
/// observed state instead. A blind rollback against a committed/absent component
/// fails device-side (`NotInTrial`) and masks the true cause. Returns the new
/// update_id. The rollback itself: see [`roll_back_pending_trial`].
async fn open_update_or_rollback_pending(
    flash_client: &FlashClient,
    comp: &str,
    name: &str,
    version: &str,
    run: &mut StagingRun<'_>,
) -> Result<String, EngineError> {
    match flash_client.open_update_with(name, version).await {
        Ok(id) => Ok(id),
        Err(FlashError::Server { ref message, .. }) if refused_as_in_trial(message) => {
            // Positive confirmation gates the destructive rollback: read the node's
            // update-state off the wire (connection recovered from the flash client).
            let cfg = flash_client.config();
            let state = read_node_update_state(
                &cfg.connection.base_url,
                &cfg.paths,
                cfg.connection.bearer.as_deref().unwrap_or(""),
                cfg.insecure,
                cfg.ca_cert_pem.as_deref(),
            )
            .await;
            match state {
                // `acted_matches` carries the one-way host-os→host bank-set alias.
                Ok(s)
                    if s.phase == "Trial"
                        && s.components.iter().any(|c| acted_matches(comp, c)) =>
                {
                    tracing::info!(
                        component = %comp,
                        detail = %message,
                        "previous upgrade still in trial — auto-rolling back before new flash"
                    );
                    roll_back_pending_trial(flash_client, comp, run).await?;
                    flash_client
                        .open_update_with(name, version)
                        .await
                        .map_err(|e| EngineError::FlashFailed {
                            component: comp.to_string(),
                            message: format!("open_update after rollback: {e}"),
                        })
                }
                Ok(s) => Err(EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!(
                        "device refused open as in-trial but x-update-state reports \
                         phase={} (components={:?}) — not auto-rolling back; inspect device \
                         state: {message}",
                        s.phase, s.components
                    ),
                }),
                Err(e) => Err(EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!(
                        "device refused open as in-trial but the x-update-state probe \
                         failed ({e}) — not auto-rolling back; inspect device state: {message}"
                    ),
                }),
            }
        }
        Err(e) => Err(EngineError::FlashFailed {
            component: comp.to_string(),
            message: format!("open_update: {e}"),
        }),
    }
}

/// Roll back the confirmed pending trial of `comp`. On `/v1` rollback is a node
/// operation: the node rollback, once per run, since it covers every member of
/// the node transaction (a later refusal in the same run is only reopened). The
/// legacy tree takes the component's `x-ota-force-rollback` as before.
async fn roll_back_pending_trial(
    flash_client: &FlashClient,
    comp: &str,
    run: &mut StagingRun<'_>,
) -> Result<(), EngineError> {
    let cfg = flash_client.config();
    if cfg.paths.is_v1() {
        if run.node_trial_rolled_back {
            info!(component = %comp, "node trial already rolled back in this run — reopening");
            return Ok(());
        }
        let (url, paths) = (&cfg.connection.base_url, &cfg.paths);
        let (insecure, ca) = (cfg.insecure, cfg.ca_cert_pem.as_deref());
        let node_token = run.tokens.token("").await?;
        info!(component = %comp, "pending trial — node rollback");
        rollback_node_trials(url, paths, &[comp.to_string()], &node_token, insecure, ca).await?;
        run.node_trial_rolled_back = true;
        return Ok(());
    }
    flash_client
        .force_rollback()
        .await
        .map_err(|e| EngineError::FlashFailed {
            component: comp.to_string(),
            message: format!("force_rollback of pending trial: {e}"),
        })
}

/// An update in the middle of its execute: in phase execute, running, not yet
/// waiting for a verdict. A node verdict is refused (409) while one is.
fn executing(body: &UpdateStatusBody) -> bool {
    body.phase == "execute" && !body.is_terminal() && !body.is_awaiting_verdict()
}

/// `/v1`: wait until `update_id` on `comp` is no longer in the middle of its
/// execute, polling its status at the flash client's poll interval within its
/// execute budget — the limits the execute wait itself uses. `Ok(true)` once it
/// left that state after having been in it; `Ok(false)` when it was not in it
/// (or its status cannot be read).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn wait_out_execute(
    server_url: &str,
    paths: &Paths,
    comp: &str,
    gateway_id: Option<&str>,
    update_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<bool, EngineError> {
    let flash_client = build_flash_client(
        server_url,
        paths,
        comp,
        gateway_id,
        token,
        insecure,
        ca_cert_pem,
    )?;
    flash_client
        .attach(update_id)
        .await
        .map_err(|e| EngineError::FlashFailed {
            component: comp.to_string(),
            message: format!("attach: {e}"),
        })?;
    let timeouts = &flash_client.config().timeouts;
    let interval = std::time::Duration::from_millis(timeouts.flash_poll_ms);
    let budget = std::time::Duration::from_millis(timeouts.execute_budget_ms);
    let deadline = tokio::time::Instant::now() + budget;
    let mut waited = false;
    loop {
        match flash_client.spec_status().await {
            Ok(body) if executing(&body) => {}
            _ => return Ok(waited),
        }
        if tokio::time::Instant::now() > deadline {
            return Err(EngineError::Timeout {
                component: comp.to_string(),
                operation: format!("update {update_id} still executing after {budget:?}"),
            });
        }
        waited = true;
        tokio::time::sleep(interval).await;
    }
}

/// The node's `x-update-state` — the update-transaction `phase` plus the
/// component ids it covers (component-mgr `sovd/routes.rs` `UpdateStateResponse`).
#[derive(serde::Deserialize)]
pub(crate) struct NodeUpdateStateProbe {
    phase: String,
    #[serde(default)]
    pub(crate) components: Vec<String>,
    /// The node's boot id (x-update addition) — carried, not yet used.
    #[serde(default)]
    #[allow(dead_code)]
    pub node_boot_id: Option<String>,
    /// Per-component bank facts (machine-manager v0.1.14+); absent on older servers.
    #[serde(default)]
    banks: Vec<BankProbe>,
    /// Why a `RebootPending` node owes its restart: `activation` or `rollback`.
    /// Absent on older servers, which read as None.
    #[serde(default)]
    reboot_reason: Option<String>,
}

impl NodeUpdateStateProbe {
    /// Whether the node owes a restart because of a rollback: the rolled-back
    /// members keep running until the node boots again.
    pub(crate) fn rollback_restart_owed(&self) -> bool {
        self.phase == "RebootPending" && self.reboot_reason.as_deref() == Some("rollback")
    }
}

/// One `banks[]` entry of `x-update-state` — only what part resume reads.
#[derive(serde::Deserialize)]
struct BankProbe {
    id: String,
    /// The bank being staged; `null` when nothing is staged. A half-staged bank
    /// reports its verified parts with `sealed: false`.
    #[serde(default)]
    inactive: Option<BankSideProbe>,
}

#[derive(serde::Deserialize)]
struct BankSideProbe {
    #[serde(default)]
    images: HashMap<String, ImageProbe>,
}

#[derive(serde::Deserialize)]
struct ImageProbe {
    /// Lowercase hex of the inner (plaintext) digest — the manifest's `image_digest`.
    sha256: String,
}

/// The digests of the parts `comp`'s inactive bank already holds (sealed or
/// not) — the payloads a resumed staging need not send again. Empty when the
/// component has no bank entry or nothing is staged.
fn staged_part_digests(state: &NodeUpdateStateProbe, comp: &str) -> HashSet<String> {
    state
        .banks
        .iter()
        .filter(|b| acted_matches(comp, &b.id))
        .filter_map(|b| b.inactive.as_ref())
        .flat_map(|side| side.images.values())
        .map(|img| img.sha256.to_ascii_lowercase())
        .collect()
}

/// `part name → lowercase hex image_digest` for every manifest component that
/// states a digest. The part name is the last segment of the component id —
/// what the device names the staged image after and what a `#<part>` payload
/// uri strips to. (The component's own uri is no key: a content-addressed
/// envelope gives `sha256:<outer>` there, never the payload's `#<part>`.)
fn manifest_part_digests(manifest: &sumo_onboard::Manifest) -> HashMap<String, String> {
    (0..manifest.component_count())
        .filter_map(|i| {
            let name = manifest.component_id(i)?.last()?;
            Some((
                String::from_utf8_lossy(name).into_owned(),
                digest_hex(manifest, i)?,
            ))
        })
        .collect()
}

/// `uri → lowercase hex image_digest` for every manifest component that states
/// both — the fallback for a payload addressed by a real uri, not `#<part>`.
fn manifest_uri_digests(manifest: &sumo_onboard::Manifest) -> HashMap<String, String> {
    (0..manifest.component_count())
        .filter_map(|i| Some((manifest.uri(i)?.to_string(), digest_hex(manifest, i)?)))
        .collect()
}

fn digest_hex(manifest: &sumo_onboard::Manifest, i: usize) -> Option<String> {
    let (digest,) = manifest.image_digest(i)?;
    Some(digest.bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// `GET {node}/data/x-update-state` — a NODE-level vendor resource (the tree's
/// root, or the node on a `/v1` node server: [`Paths::node_level`]), so it is
/// read with a direct GET (not the per-component `SovdClient::read_data`). On
/// `/v1` the answer is an ISO 17978-3 `ReadValue` whose `data` is the state; on
/// the legacy tree it is the bare state. `Err` when the resource is
/// unreachable/absent (an older device predating the field) or the body will
/// not parse — the caller treats any failure as unconfirmed and refuses the
/// destructive rollback.
pub(crate) async fn read_node_update_state(
    server_url: &str,
    paths: &Paths,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<NodeUpdateStateProbe, EngineError> {
    let answer = node_update_state_answer(server_url, paths, token, insecure, ca_cert_pem).await?;
    parse_node_update_state(paths, answer)
}

/// [`read_node_update_state`] with a 404 read as `None`: the device has no node
/// update state at all.
pub(crate) async fn read_node_update_state_if_served(
    server_url: &str,
    paths: &Paths,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Option<NodeUpdateStateProbe>, EngineError> {
    let answer = node_update_state_answer(server_url, paths, token, insecure, ca_cert_pem).await?;
    if answer.1 == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    parse_node_update_state(paths, answer).map(Some)
}

/// The node update state's answer: the resource read, its status and body.
async fn node_update_state_answer(
    server_url: &str,
    paths: &Paths,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(&'static str, reqwest::StatusCode, String), EngineError> {
    // Same one-off CA-trust seam as the node-verdict POST.
    let client = build_verdict_client(insecure, ca_cert_pem, "x-update-state")?;
    let base = server_url.trim_end_matches('/');
    let url = |resource: &str| format!("{base}{}", paths.node_level(&format!("/data/{resource}")));
    let resource = "x-update-state";
    let answer = send_node_request(client.get(url(resource)), token, resource).await?;
    // Transitional, legacy tree only: hosts before the x-update aliases
    // (sumo-machine-manager < v0.1.13 / SOVDd v0.1.0) answer 404 here; remove with
    // the x-ota retirement. On `/v1` the 404 is the answer.
    #[cfg(feature = "dialect-legacy")]
    let (resource, answer) = if !paths.is_v1() && answer.0 == reqwest::StatusCode::NOT_FOUND {
        let resource = "x-ota-update-state";
        info!("x-update-state not served (404) — falling back to legacy {resource}");
        let answer = send_node_request(client.get(url(resource)), token, resource).await?;
        (resource, answer)
    } else {
        (resource, answer)
    };
    let (status, body) = answer;
    Ok((resource, status, body))
}

/// The state out of [`node_update_state_answer`]; a non-2xx answer or a body that
/// will not parse is the error.
fn parse_node_update_state(
    paths: &Paths,
    (resource, status, body): (&'static str, reqwest::StatusCode, String),
) -> Result<NodeUpdateStateProbe, EngineError> {
    if !status.is_success() {
        return Err(EngineError::FlashFailed {
            component: "node".to_string(),
            message: format!("{resource}: HTTP {status}: {body}"),
        });
    }
    let state = if paths.is_v1() {
        serde_json::from_str::<ReadValue<NodeUpdateStateProbe>>(&body).map(|v| v.data)
    } else {
        serde_json::from_str(&body)
    };
    state.map_err(|e| EngineError::FlashFailed {
        component: "node".to_string(),
        message: format!("{resource}: unparseable body ({e}): {body}"),
    })
}

/// An ISO 17978-3 `ReadValue` (Table 85) — a `/v1` data read: the value is `data`.
#[derive(serde::Deserialize)]
struct ReadValue<T> {
    data: T,
}

/// Send one node-level request (bearer attached when `token` is set) and return
/// the status and body text. A transport failure is a `FlashFailed` naming `label`.
async fn send_node_request(
    req: reqwest::RequestBuilder,
    token: &str,
    label: &str,
) -> Result<(reqwest::StatusCode, String), EngineError> {
    let req = if token.is_empty() {
        req
    } else {
        req.bearer_auth(token)
    };
    let resp = req.send().await.map_err(|e| EngineError::FlashFailed {
        component: "node".to_string(),
        message: format!("{label}: {e}"),
    })?;
    let status = resp.status();
    Ok((status, resp.text().await.unwrap_or_default()))
}

/// Result of staging one ECU (before reset).
pub struct EcuFlashResult {
    /// The `/updates` package id opened for this stage — captured so the
    /// engine can re-`attach` a fresh post-reset FlashClient.
    pub update_id: String,
    pub update_type: UpdateType,
    pub active_version: Option<String>,
    pub previous_version: Option<String>,
    /// `true` when `execute()` paused at `substate=awaiting-verdict` (banked +
    /// orchestrated) — reset then the verdict follow.
    pub awaiting_verdict: bool,
}

/// Classify a manifest by inspecting its SUIT command sequences.
fn classify_manifest(
    envelope: &[u8],
    trust_anchor: &[u8],
) -> Result<(UpdateType, sumo_onboard::Manifest), EngineError> {
    let crypto = RustCryptoBackend::new();
    let validator = Validator::new(trust_anchor, None);
    let manifest = validator
        .validate_envelope(envelope, &crypto, 0)
        .map_err(|e| EngineError::Manifest(format!("{e:?}")))?;

    let update_type = if is_container_image_manifest(&manifest) {
        UpdateType::Application
    } else if manifest.disable_target().is_some() {
        // A signed SUIT *disable* manifest carries no install/invoke and no
        // payload — without this it would fall through to Policy (a no-op) and
        // the device would never enact the deactivation.
        UpdateType::Removal
    } else if manifest.has_install() || manifest.has_invoke() {
        UpdateType::Firmware
    } else {
        UpdateType::Policy
    };

    Ok((update_type, manifest))
}

fn is_container_image_manifest(manifest: &sumo_onboard::Manifest) -> bool {
    manifest
        .component_id(0)
        .is_some_and(|segments| match segments {
            [_, component, ..] => component.as_slice() == b"container_image",
            _ => false,
        })
}

/// One job registered, uploaded and prepared — not yet executed, so nothing
/// is armed. What [`execute_prepared`] needs to arm it.
pub(crate) struct PreparedUpdate {
    pub update_id: String,
    pub update_type: UpdateType,
}

/// Transfer one job: register the update, upload its parts, prepare it — ends
/// before execute, so it arms nothing (see [`execute_prepared`]). On any
/// failure the update it registered is aborted. **Precondition:** the driver
/// has already unlocked the ECU (programming session + security).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn flash_ecu_to_staging(
    job: &FlashJob,
    server_url: &str,
    paths: &Paths,
    trust_anchor: &[u8],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    run: &mut StagingRun<'_>,
) -> Result<PreparedUpdate, EngineError> {
    let comp = &job.component_id;
    let gw = job.gateway_id.as_deref();

    // Classify the manifest (keep the parsed envelope to name the package).
    let (update_type, opaque_firmware, manifest) = match classify_manifest(
        &job.envelope,
        trust_anchor,
    ) {
        Ok((ut, m)) => (ut, false, Some(m)),
        Err(_) => {
            debug!(component = %comp, "package is not a SUIT envelope — treating as opaque firmware");
            (UpdateType::Firmware, true, None)
        }
    };

    // Derive a meaningful /updates package identity from the SUIT model/vendor
    // name + text-version, falling back to the component id.
    let pkg_name = manifest
        .as_ref()
        .and_then(|m| m.text_model_name(0).or_else(|| m.text_vendor_name(0)))
        .unwrap_or(comp.as_str())
        .to_string();
    let pkg_version = manifest
        .as_ref()
        .and_then(|m| m.text_version(0))
        .unwrap_or_default()
        .to_string();
    info!(component = %comp, gateway = ?gw, update_type = ?update_type, "starting ECU flash (assumes already unlocked)");

    let flash_client =
        build_flash_client(server_url, paths, comp, gw, token, insecure, ca_cert_pem)?;

    let update_id =
        open_update_or_rollback_pending(&flash_client, comp, &pkg_name, &pkg_version, run).await?;
    info!(component = %comp, update_id = %update_id, "opened /updates session");

    // Transfer to completion; on ANY failure, best-effort DELETE the
    // session so the device aborts and wipes the staging bank dir — otherwise
    // a failed upload (e.g. ENOSPC mid-payload) leaves partial files that eat
    // the partition until the next flash's prepare_target reclaims them, which
    // is exactly what makes the retry fail again on a full disk.
    let staged: Result<(), EngineError> = async {
        info!(component = %comp, size = job.envelope.len(), "uploading manifest");
        flash_client
            .upload_part("manifest", &job.envelope)
            .await
            .map_err(|e| EngineError::FlashFailed {
                component: comp.to_string(),
                message: format!("manifest upload: {e}"),
            })?;

        if let (false, Some(manifest)) = (opaque_firmware, manifest.as_ref()) {
            // Resume per part: skip the payloads whose digest the component's
            // staging bank already holds (from an interrupted earlier attempt).
            // The server would accept a re-send without writing; skipping only
            // saves the transfer. Unreadable state ⇒ upload everything.
            let present = if job.payloads.is_empty() {
                HashSet::new()
            } else {
                match read_node_update_state(server_url, paths, token, insecure, ca_cert_pem).await
                {
                    Ok(state) => staged_part_digests(&state, comp),
                    Err(e) => {
                        debug!(component = %comp, "x-update-state unreadable ({e}) — uploading every part");
                        HashSet::new()
                    }
                }
            };
            let (by_name, by_uri) = (
                manifest_part_digests(manifest),
                manifest_uri_digests(manifest),
            );
            let (skipped, pending): (Vec<_>, Vec<_>) = job.payloads.iter().partition(|p| {
                by_name
                    .get(p.uri.trim_start_matches('#'))
                    .or_else(|| by_uri.get(&p.uri))
                    .is_some_and(|d| present.contains(d))
            });
            if !job.payloads.is_empty() {
                info!(
                    component = %comp,
                    "{} of {} parts already staged, uploading {}",
                    skipped.len(),
                    job.payloads.len(),
                    pending.len()
                );
                if !skipped.is_empty() {
                    let names: Vec<_> = skipped.iter().map(|p| p.uri.as_str()).collect();
                    debug!(component = %comp, "skipping staged parts {names:?}");
                }
            }
            // SUIT-backed: upload detached payloads in component order, streaming
            // files so a multi-hundred-MB image never lands in RAM.
            for payload in pending {
                // Size up front so the per-payload log reports it *before* a big
                // (hundreds-of-MB) upload starts, then throughput after it finishes.
                let size: u64 = match &payload.source {
                    PayloadSource::File(path) => tokio::fs::metadata(path)
                        .await
                        .map_err(|e| EngineError::FlashFailed {
                            component: comp.to_string(),
                            message: format!("stat payload {}: {e}", path.display()),
                        })?
                        .len(),
                    PayloadSource::Bytes(bytes) => bytes.len() as u64,
                };
                let mb = size as f64 / 1_048_576.0;
                info!(component = %comp, uri = %payload.uri, "uploading payload ({mb:.2} MB)");
                let started = std::time::Instant::now();
                match &payload.source {
                    PayloadSource::File(path) => {
                        let file = tokio::fs::File::open(path).await.map_err(|e| {
                            EngineError::FlashFailed {
                                component: comp.to_string(),
                                message: format!("open payload {}: {e}", path.display()),
                            }
                        })?;
                        let body =
                            reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(file));
                        flash_client
                            .upload_part_stream(&payload.uri, body, Some(size))
                            .await
                            .map_err(|e| EngineError::FlashFailed {
                                component: comp.to_string(),
                                message: format!("payload upload ({}): {e}", payload.uri),
                            })?;
                    }
                    PayloadSource::Bytes(bytes) => {
                        flash_client
                            .upload_part(&payload.uri, bytes)
                            .await
                            .map_err(|e| EngineError::FlashFailed {
                                component: comp.to_string(),
                                message: format!("payload upload ({}): {e}", payload.uri),
                            })?;
                    }
                }
                let secs = started.elapsed().as_secs_f64();
                let rate = if secs > 0.0 { mb / secs } else { 0.0 };
                info!(
                    component = %comp,
                    uri = %payload.uri,
                    "uploaded payload: {mb:.2} MB in {secs:.2}s ({rate:.2} MB/s)"
                );
            }
        }

        prepare_update(&flash_client, comp, update_type).await
    }
    .await;

    match staged {
        Ok(()) => Ok(PreparedUpdate {
            update_id,
            update_type,
        }),
        Err(e) => {
            abort_or_warn(
                server_url,
                paths,
                comp,
                gw,
                &update_id,
                token,
                insecure,
                ca_cert_pem,
            )
            .await;
            Err(e)
        }
    }
}

/// [`abort_update_session`], best effort: a failed abort is only warned.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn abort_or_warn(
    server_url: &str,
    paths: &Paths,
    comp: &str,
    gateway_id: Option<&str>,
    update_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) {
    if let Err(de) = abort_update_session(
        server_url,
        paths,
        comp,
        gateway_id,
        update_id,
        token,
        insecure,
        ca_cert_pem,
    )
    .await
    {
        tracing::warn!(
            component = %comp,
            update_id = %update_id,
            error = %de,
            "staging failed AND session abort failed — partial staging may remain on device"
        );
    }
}

/// `DELETE /updates/{update_id}` — abort the session server-side (drops it
/// from the updates store; the device's `abort_flash` wipes the staging bank
/// dir). Bare reqwest with the same TLS/auth seams as `node_verdict`, not a
/// `FlashClient` method, so it doesn't wait on an upstream SOVDd
/// release/tag/bump wave for one verb. Best-effort: 404 (session already
/// gone) is success. On `/v1` a DELETE while the update is still in its execute
/// phase answers 405 (ISO 17978-3 §7.18.8): an error like any other non-2xx,
/// named as such.
#[allow(clippy::too_many_arguments)]
async fn abort_update_session(
    server_url: &str,
    paths: &Paths,
    comp: &str,
    gateway_id: Option<&str>,
    update_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), EngineError> {
    // Same base-prefix shape as FlashConfig::base_prefix — sub-entity
    // components live under {member(gateway)}/apps/{app}.
    let comp_path = match gateway_id {
        Some(gw) => paths.app(gw, &comp.replace('/', "%2F")),
        None => paths.member(comp),
    };
    let url = format!(
        "{}{comp_path}/updates/{update_id}",
        server_url.trim_end_matches('/')
    );
    let builder = reqwest::Client::builder();
    let builder = match ca_cert_pem {
        Some(pem) => {
            builder.add_root_certificate(reqwest::Certificate::from_pem(pem).map_err(|e| {
                EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!("abort: parse ca_cert_pem: {e}"),
                }
            })?)
        }
        None => builder.danger_accept_invalid_certs(insecure),
    };
    let client = builder.build().map_err(|e| EngineError::FlashFailed {
        component: comp.to_string(),
        message: format!("abort: build client: {e}"),
    })?;
    let mut req = client.delete(&url);
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    let resp = req.send().await.map_err(|e| EngineError::FlashFailed {
        component: comp.to_string(),
        message: format!("abort: {e}"),
    })?;
    let status = resp.status();
    if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
        Ok(())
    } else if paths.is_v1() && status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        Err(EngineError::FlashFailed {
            component: comp.to_string(),
            message: format!(
                "abort session: HTTP {status} — the update is still in its execute phase, \
                 which this tree does not delete"
            ),
        })
    } else {
        Err(EngineError::FlashFailed {
            component: comp.to_string(),
            message: format!("abort session: HTTP {status}"),
        })
    }
}

/// §7.18.5 prepare — called by [`flash_ecu_to_staging`] after the uploads
/// succeed, inside its failure-abort wrapper. A policy has nothing to prepare.
async fn prepare_update(
    flash_client: &FlashClient,
    comp: &str,
    update_type: UpdateType,
) -> Result<(), EngineError> {
    match update_type {
        UpdateType::Firmware | UpdateType::Application | UpdateType::Removal => {
            // §7.18.5 prepare: server runs verify_part + waits for staging.
            info!(component = %comp, "running PUT /prepare");
            let prepared = flash_client
                .prepare()
                .await
                .map_err(|e| EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!("prepare: {e}"),
                })?;
            if prepared.status != "completed" {
                return Err(EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!(
                        "prepare ended at {}/{}: {}",
                        prepared.phase,
                        prepared.status,
                        prepared
                            .error
                            .map(|e| e.message)
                            .unwrap_or_else(|| "no error detail".into())
                    ),
                });
            }
        }
        UpdateType::Policy => {}
    }
    Ok(())
}

/// §7.18.6 execute of a [`PreparedUpdate`] — arms it (banked firmware pauses at
/// awaiting-verdict). Attaches a fresh flash client (no request). Does not
/// abort on failure: the caller aborts what it did not arm.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_prepared(
    job: &FlashJob,
    prepared: &PreparedUpdate,
    server_url: &str,
    paths: &Paths,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<EcuFlashResult, EngineError> {
    let comp = &job.component_id;
    let (update_id, update_type) = (prepared.update_id.clone(), prepared.update_type);
    match update_type {
        UpdateType::Firmware | UpdateType::Application | UpdateType::Removal => {
            let flash_client = build_flash_client(
                server_url,
                paths,
                comp,
                job.gateway_id.as_deref(),
                token,
                insecure,
                ca_cert_pem,
            )?;
            flash_client
                .attach(&update_id)
                .await
                .map_err(|e| EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!("attach: {e}"),
                })?;

            // §7.18.6 execute. Firmware opts into orchestrated mode (banked
            // pauses at awaiting-verdict; singleshot ignores the flag and
            // auto-completes). Application and Removal have no trial phase —
            // Removal (disable) is irreversible, so it never orchestrates.
            let want_orchestrated = matches!(update_type, UpdateType::Firmware);
            info!(component = %comp, orchestrated = want_orchestrated, "running PUT /execute");
            let executed = flash_client.execute(want_orchestrated).await.map_err(|e| {
                EngineError::FlashFailed {
                    component: comp.to_string(),
                    message: format!("execute: {e}"),
                }
            })?;
            let awaiting_verdict = match (executed.status.as_str(), executed.substate.as_deref()) {
                ("completed", _) => {
                    info!(component = %comp, "execute completed (singleshot or unorchestrated)");
                    false
                }
                ("inProgress", Some("awaiting-verdict")) => {
                    info!(component = %comp, "execute paused at awaiting-verdict");
                    true
                }
                _ => {
                    return Err(EngineError::FlashFailed {
                        component: comp.to_string(),
                        message: format!(
                            "execute ended at {}/{} substate={:?}: {}",
                            executed.phase,
                            executed.status,
                            executed.substate,
                            executed
                                .error
                                .map(|e| e.message)
                                .unwrap_or_else(|| "no error detail".into())
                        ),
                    });
                }
            };

            return Ok(EcuFlashResult {
                update_id,
                update_type,
                active_version: None,
                previous_version: None,
                awaiting_verdict,
            });
        }
        UpdateType::Policy => {
            info!(component = %comp, "policy applied (no flash/reset needed)");
        }
    }

    Ok(EcuFlashResult {
        update_id,
        update_type,
        active_version: None,
        previous_version: None,
        awaiting_verdict: false,
    })
}

/// Build a base-URL `SovdClient` for reading `/status` (bearer token when
/// non-empty). Cheap to construct per call.
fn status_client(
    server_url: &str,
    paths: &Paths,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<SovdClient, EngineError> {
    let client = if token.is_empty() {
        SovdClient::new_verifying(server_url, insecure, ca_cert_pem)
    } else {
        SovdClient::with_bearer_token_verifying(server_url, token, insecure, ca_cert_pem)
    };
    client
        .map(|c| c.with_paths(paths.clone()))
        .map_err(|e| EngineError::Sovd {
            component: String::new(),
            message: format!("sovd client: {e}"),
        })
}

/// Read a component's heartbeat `boot_id` from `/status` `x-runtime`.
/// `None` when the component reports no heartbeat (offline, or a non-heartbeat
/// component like host-os) or `/status` is unreachable — callers treat absence
/// as "no boot_id witness" and fall back to the observed server down→up.
pub async fn read_boot_id(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Option<u32> {
    match read_lifetime(
        server_url,
        paths,
        component_id,
        token,
        insecure,
        ca_cert_pem,
    )
    .await
    {
        Lifetime::BootId(v) => Some(v),
        Lifetime::NoBootId | Lifetime::Unknown => None,
    }
}

/// What a component's `/status` says about its own lifetime — [`read_boot_id`]
/// with "readable, but no heartbeat `boot_id`" kept apart from "unreadable".
enum Lifetime {
    /// The heartbeat `boot_id` — a baseline a fresh lifetime rotates.
    BootId(u32),
    /// `/status` answered without one: the component has no lifetime id.
    NoBootId,
    /// `/status` could not be read: nothing is known.
    Unknown,
}

async fn read_lifetime(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Lifetime {
    let Ok(client) = status_client(server_url, paths, token, insecure, ca_cert_pem) else {
        return Lifetime::Unknown;
    };
    // (ii) `/status` unreadable → no heartbeat baseline. Stay quiet: the
    // connect-level down→up witness in `wait_activated` (which classifies its own
    // read errors) covers the reboot signal; here it is simply "no baseline".
    let body = match client.read_status(component_id).await {
        Ok(b) => b,
        Err(_) => return Lifetime::Unknown,
    };
    // (i) `/status` readable but no heartbeat `boot_id`. Absence is *legitimate*
    // for non-heartbeat components (e.g. host-os), so this is a debug trace, not a
    // warning — the heartbeatless node path must not cry wolf on every baseline
    // capture. (The node-wide witness is `node_boot_id`; see `read_node_boot_id`.)
    match body
        .extensions
        .get("x-runtime")
        .and_then(|r| r.get("boot_id"))
        .and_then(|v| v.as_u64())
    {
        Some(v) => Lifetime::BootId(v as u32),
        None => {
            debug!(component = %component_id, "x-runtime.boot_id absent — no heartbeat (or wire mismatch)");
            Lifetime::NoBootId
        }
    }
}

/// Read the NODE per-boot nonce from `/status` `x-runtime.node_boot_id` — a
/// string (UUID) the machine-manager stamps on EVERY component's status, changing
/// on every node reboot. This is the UNMISSABLE reboot witness for components with
/// no per-component heartbeat (`host-os`): unlike the transient SOVD down→up window
/// (which a fast reboot slips through), a changed `node_boot_id` is durable state
/// the poll can always observe. `None` when unreachable or the MM predates the
/// field (callers then fall back to the down→up witness). See the machine-manager
/// `read_entity_status` (component-mgr backend) which emits it.
pub async fn read_node_boot_id(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Option<String> {
    let client = status_client(server_url, paths, token, insecure, ca_cert_pem).ok()?;
    // (ii) `/status` unreadable → no node baseline; the down→up witness covers the
    // reboot. Quiet (the connect-level signal is `wait_activated`'s job).
    let body = match client.read_status(component_id).await {
        Ok(b) => b,
        Err(_) => return None,
    };
    // (i) `/status` readable but `node_boot_id` missing. Unlike heartbeat
    // `boot_id`, the MM stamps `node_boot_id` on EVERY component's status — its
    // absence means a wire-shape mismatch or an MM that predates the field, and
    // the reboot witness silently loses its unmissable signal. Say so loudly
    // (once per baseline capture, i.e. once per component per wait).
    match body
        .extensions
        .get("x-runtime")
        .and_then(|r| r.get("node_boot_id"))
        .and_then(|v| v.as_str())
    {
        Some(s) => Some(s.to_string()),
        None => {
            warn!(
                component = %component_id,
                "x-runtime.node_boot_id absent — wire mismatch or MM predates it"
            );
            None
        }
    }
}

/// The reboot-witness verdict — factored **pure** so the fail-closed decision is
/// unit-testable in isolation. See [`witness_decision`] / [`wait_activated`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Witness {
    /// `node_boot_id` rotated (baseline `Some`, current `Some`, and they differ)
    /// — the unmissable node-reboot signal, valid even for no-heartbeat components.
    PassNodeBootId,
    /// Heartbeat `boot_id` rotated (baseline `Some`, current `Some`, and they
    /// differ) — a fresh guest lifetime.
    PassHeartbeatBootId,
    /// An OBSERVED connect-level down→up transition: the node was seen unreachable
    /// earlier this wait, and is now `ready`.
    PassDownUp,
    /// No witness yet — keep polling until the deadline.
    NotYet,
}

/// What a reboot witness must observe for the kind of update being activated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessKind {
    /// The default: a witnessed reboot AND the component reporting `ready`
    /// again — the write is not just enacted, the component is running healthy.
    RebootAndReady,
    /// A [`UpdateType::Removal`](crate::types::UpdateType::Removal) (disable)
    /// witness: the component was just deactivated, so it never reports `ready`
    /// again and `ready` cannot be part of its pass. The node reboot ITSELF is
    /// the pass — a rotated `node_boot_id` read back off a device answering
    /// `/status`.
    RebootOnly,
}

/// Pure, fail-closed reboot-witness decision. Passes ONLY on:
/// - (a) a positive boot-id transition — `node_boot_id` OR heartbeat `boot_id`
///   with BOTH baseline and current present and differing; OR
/// - (b) an observed down→up transition — `saw_down` was set by an earlier
///   connect-level poll THIS wait, and the node is now `ready`.
///
/// Every other input yields [`Witness::NotYet`] (times out): both baselines
/// `None` with no down→up, unchanged boot ids, or a boot id that merely
/// *appeared* (`None`→`Some`) — none of which prove a reboot. A
/// [`WitnessKind::RebootAndReady`] pass ALWAYS requires `ready`; a
/// rebooted-but-not-yet-ready node keeps waiting.
fn witness_decision(
    node_baseline: Option<&str>,
    cur_node: Option<&str>,
    hb_baseline: Option<u32>,
    cur_hb: Option<u32>,
    ready: bool,
    saw_down: bool,
    kind: WitnessKind,
) -> Witness {
    let node_rotated = matches!((node_baseline, cur_node), (Some(b), Some(c)) if b != c);
    if kind == WitnessKind::RebootOnly {
        // A removed component never comes back `ready`, so its only witness is
        // the node-wide nonce rotating on a device that is answering `/status`
        // again. The heartbeat boot_id (a fresh guest lifetime) and the down→up
        // fallback are both readiness-bound, so neither applies here.
        return if node_rotated {
            Witness::PassNodeBootId
        } else {
            Witness::NotYet
        };
    }
    if !ready {
        return Witness::NotYet;
    }
    if node_rotated {
        return Witness::PassNodeBootId;
    }
    if let (Some(b), Some(c)) = (hb_baseline, cur_hb) {
        if b != c {
            return Witness::PassHeartbeatBootId;
        }
    }
    if saw_down {
        return Witness::PassDownUp;
    }
    Witness::NotYet
}

/// Classify a `/status` read failure: `true` iff the server did NOT answer at the
/// connect level (connection refused / timeout / io) — the DOWN half of a down→up
/// reboot witness. An HTTP status *response* (4xx/5xx → [`SovdClientError::ServerError`])
/// or a body that will not parse ([`SovdClientError::ParseError`]) proves the
/// server is UP, so it is NEVER a down observation (that conflation was the old
/// vacuous-pass hole). Also the "the reboot cut the call" classifier for the
/// node-restart PUT (see `FlashEngine::reset_all`).
pub fn is_connect_level(e: &SovdClientError) -> bool {
    matches!(
        e,
        SovdClientError::HttpError(_)
            | SovdClientError::ConnectionFailed(_)
            | SovdClientError::IoError(_)
            | SovdClientError::Timeout
    )
}

/// Name what the witness never saw, for the timeout error (fix: "an error that
/// names what was missing").
fn witness_timeout_reason(had_boot_baseline: bool, saw_down: bool, kind: WitnessKind) -> String {
    let boot = if had_boot_baseline {
        "boot id(s) captured but never rotated"
    } else {
        "node_boot_id absent on the wire"
    };
    if kind == WitnessKind::RebootOnly {
        // A removal witness has only the node-nonce half — naming down→up, which
        // it never uses, would misdescribe what was missing.
        return format!("no reboot witness: {boot}");
    }
    let downup = if saw_down {
        "down observed but the node never came back ready"
    } else {
        "no down→up transition observed"
    };
    format!("no reboot witness: {boot} and {downup}")
}

/// Wait until a component is **rebooted and ready** — the converged verify the
/// orchestrator uses for every reset kind. Polls `/status` (tolerating the server
/// being unreachable mid-reboot) and passes ONLY when a reboot is genuinely
/// witnessed AND `status == ready` (see [`witness_decision`]):
/// - a rotated `node_boot_id` (unmissable, works for no-heartbeat host-os) or a
///   rotated heartbeat `boot_id` (a fresh guest lifetime); OR
/// - an OBSERVED connect-level down→up transition (the node was seen unreachable,
///   then answered ready) — the fallback for components with no boot-id witness.
///
/// A [`WitnessKind::RebootOnly`] witness (a Removal, which never reports `ready`
/// again) drops the `ready` conjunct and passes on the rotated `node_boot_id`
/// alone — see [`witness_decision`].
///
/// Fail-closed: if the deadline expires with none of the above, it errors naming
/// the missing witness. A boot id that merely *appears* (`None`→`Some`), an HTTP
/// error response, or a transient non-connect read error do **not** pass — only a
/// real reboot does.
///
/// `rebase` (a [`BaseResolver`] + the engine's shared base URL): once the node
/// has been observed down, every poll that yields no witness asks the resolver
/// where the device answers now; a changed base rebuilds the status client on it
/// and is stored back as the engine's base. `None` polls `server_url` throughout.
#[allow(clippy::too_many_arguments)]
pub async fn wait_activated(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    baseline: Option<u32>,
    node_baseline: Option<String>,
    timeout_secs: u64,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    kind: WitnessKind,
    rebase: Option<(&dyn BaseResolver, &RwLock<String>)>,
) -> Result<(), EngineError> {
    wait_witnessed(
        server_url,
        paths,
        component_id,
        baseline,
        node_baseline,
        timeout_secs,
        token,
        insecure,
        ca_cert_pem,
        kind,
        false,
        rebase,
    )
    .await
}

/// [`wait_activated`], plus: with `ready_proves`, a `ready` read is itself the
/// pass. Only for a component restart the server answered, of a component with
/// no lifetime id of its own (see [`restart_and_verify`]).
#[allow(clippy::too_many_arguments)]
async fn wait_witnessed(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    baseline: Option<u32>,
    node_baseline: Option<String>,
    timeout_secs: u64,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    kind: WitnessKind,
    ready_proves: bool,
    rebase: Option<(&dyn BaseResolver, &RwLock<String>)>,
) -> Result<(), EngineError> {
    let mut client = status_client(server_url, paths, token, insecure, ca_cert_pem)?;
    let mut current_url = server_url.to_string();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    // The DOWN half of a down→up transition (1b): set once a poll fails at the
    // CONNECT level (the node is unreachable, i.e. rebooting), so a later ready
    // read completes the transition. Local to this wait — NOT a permanent latch —
    // and set ONLY by a connect-level failure (an HTTP status response proves the
    // server is up and must not count).
    let mut saw_down = false;
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        match client.read_status(component_id).await {
            Ok(body) => {
                let ready = matches!(body.status, EntityStatus::Ready);
                let runtime = body.extensions.get("x-runtime");
                let cur = runtime
                    .and_then(|r| r.get("boot_id"))
                    .and_then(|v| v.as_u64())
                    .map(|v| v as u32);
                let cur_node = runtime
                    .and_then(|r| r.get("node_boot_id"))
                    .and_then(|v| v.as_str());
                match witness_decision(
                    node_baseline.as_deref(),
                    cur_node,
                    baseline,
                    cur,
                    ready,
                    saw_down,
                    kind,
                ) {
                    // The answered restart of a component without a lifetime id
                    // is proven by the component reporting `ready` (§7.19).
                    Witness::NotYet if ready_proves && ready => {
                        info!(
                            component = %component_id,
                            "restart accepted and component reports ready — no lifetime id to rotate"
                        );
                        return Ok(());
                    }
                    Witness::NotYet => {}
                    // Name the down→up pass (and the base move, if any): it is the
                    // only witness when a restart took the server process with it
                    // and the component reports no fresh lifetime of its own.
                    Witness::PassDownUp => {
                        info!(
                            component = %component_id,
                            old_base = %server_url,
                            base = %current_url,
                            "restart witnessed: server went down and came back ready"
                        );
                        return Ok(());
                    }
                    pass => {
                        info!(component = %component_id, witness = ?pass, "reboot witnessed — component ready");
                        return Ok(());
                    }
                }
            }
            // Classify the read failure: only a CONNECT-level failure (node
            // unreachable) is the DOWN half of the witness. An HTTP status
            // response (4xx/5xx) or an unparseable body proves the server is UP,
            // so it never counts as down — that was the vacuous-pass hole.
            Err(e) => {
                if is_connect_level(&e) {
                    saw_down = true;
                } else {
                    debug!(component = %component_id, error = %e, "status poll: server answered, no witness yet");
                }
            }
        }
        // The device may answer on another base after the restart (http while
        // unprovisioned → https once the restart applied provisioning), so the old
        // one stays dead. Once the node was seen down, ask where it is now.
        if let (Some((resolver, slot)), true) = (rebase, saw_down) {
            if let Some(new_url) = resolver.resolve().await {
                if new_url != current_url {
                    info!(old = %current_url, new = %new_url, "device base changed after restart");
                    client = status_client(&new_url, paths, token, insecure, ca_cert_pem)?;
                    *slot.write().unwrap() = new_url.clone();
                    current_url = new_url;
                }
            }
        }
        if tokio::time::Instant::now() > deadline {
            // A removal witness passes on the node nonce alone, so only ITS
            // presence belongs in the reason.
            let had_boot_baseline = match kind {
                WitnessKind::RebootOnly => node_baseline.is_some(),
                WitnessKind::RebootAndReady => node_baseline.is_some() || baseline.is_some(),
            };
            let operation = if ready_proves {
                "no restart witness: restart accepted, component never reported ready".to_string()
            } else {
                witness_timeout_reason(had_boot_baseline, saw_down, kind)
            };
            return Err(EngineError::Timeout {
                component: component_id.to_string(),
                operation,
            });
        }
    }
}

/// Local reset of one component: capture its boot_id, restart it, and wait for a
/// fresh, ready lifetime — the per-component analogue of the node path, same
/// `/status` boot_id witness, just a per-component `status/restart` instead of a
/// coalesced node reboot. A server that restarts its whole process on the
/// component restart is witnessed by the observed down→up, and `rebase` follows
/// it to a new base exactly as on the node path (see [`wait_activated`]).
///
/// A component whose readable `/status` carries no lifetime id of its own (no
/// heartbeat `boot_id`) has nothing to rotate: when the server ANSWERED its
/// restart with success, the component then reporting `ready` is the proof
/// (ISO 17978-3 §7.19: `PUT status/restart`, then read `status`). An unreadable
/// pre-restart `/status` or a restart call cut at the connect level keeps the
/// reboot witness alone.
#[allow(clippy::too_many_arguments)]
pub async fn restart_and_verify(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    gateway_id: Option<&str>,
    timeout_secs: u64,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    rebase: Option<(&dyn BaseResolver, &RwLock<String>)>,
) -> Result<(), EngineError> {
    let lifetime = read_lifetime(
        server_url,
        paths,
        component_id,
        token,
        insecure,
        ca_cert_pem,
    )
    .await;
    let answered = trigger_local_restart(
        server_url,
        paths,
        component_id,
        gateway_id,
        token,
        insecure,
        ca_cert_pem,
    )
    .await?;
    let (baseline, ready_proves) = match lifetime {
        Lifetime::BootId(v) => (Some(v), false),
        Lifetime::NoBootId => (None, answered),
        Lifetime::Unknown => (None, false),
    };
    wait_witnessed(
        server_url,
        paths,
        component_id,
        baseline,
        // Local per-component restart (not a node reboot) — the node_boot_id
        // doesn't change, so no node witness here: the heartbeat boot_id, the
        // down→up, or (no lifetime id, restart answered) `ready` proves it.
        None,
        timeout_secs,
        token,
        insecure,
        ca_cert_pem,
        WitnessKind::RebootAndReady,
        ready_proves,
        rebase,
    )
    .await
}

/// The single node-level verdict operation id (the verdict word in the body) of machine
/// managers before v0.1.19. Legacy tree only.
// Transitional: those hosts answer 404 on `x-update-commit` / `x-update-rollback`;
// remove with the x-ota retirement.
#[cfg(feature = "dialect-legacy")]
const NODE_VERDICT_OP: &str = "x-update-verdict";

/// The verdict of a node-level `x-update-commit` / `x-update-rollback` execution.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NodeVerdict {
    Commit,
    Rollback,
}

impl NodeVerdict {
    /// The node-level operation id of this verdict.
    fn op_id(self) -> &'static str {
        match self {
            NodeVerdict::Commit => "x-update-commit",
            NodeVerdict::Rollback => "x-update-rollback",
        }
    }

    /// The operation tried when `op_id` answers 404: `x-update-commit` /
    /// `x-update-rollback` → `x-update-verdict` → the legacy x-ota op → none.
    ///
    /// A 401/403 also walks to the next op when one exists: servers predating the
    /// per-verdict ops map their path to the generic `operations:execute` scope,
    /// which the delegate certificate may not grant, so they refuse before any 404.
    /// The real fix is the key issuer granting that scope; on the last op a 401/403
    /// still surfaces as an error. Legacy tree only: on `/v1` there is no walk.
    #[cfg(feature = "dialect-legacy")]
    fn fallback_op_id(self, op_id: &str) -> Option<&'static str> {
        if op_id == self.op_id() {
            Some(NODE_VERDICT_OP)
        } else if op_id == NODE_VERDICT_OP {
            Some(self.legacy_op_id())
        } else {
            None
        }
    }

    /// The `verdict` word in the `x-update-verdict` / legacy POST body.
    #[cfg(feature = "dialect-legacy")]
    fn word(self) -> &'static str {
        match self {
            NodeVerdict::Commit => "commit",
            NodeVerdict::Rollback => "rollback",
        }
    }

    /// The legacy per-verdict x-ota operation id.
    // Transitional: hosts before the x-update aliases (sumo-machine-manager <
    // v0.1.13 / SOVDd v0.1.0) answer 404 on `x-update-*`; remove with the x-ota
    // retirement.
    #[cfg(feature = "dialect-legacy")]
    fn legacy_op_id(self) -> &'static str {
        match self {
            NodeVerdict::Commit => "x-ota-commit-trials",
            NodeVerdict::Rollback => "x-ota-rollback-trials",
        }
    }

    /// The execution record's `result` key listing the components acted on.
    fn acted_key(self) -> &'static str {
        match self {
            NodeVerdict::Commit => "committed",
            NodeVerdict::Rollback => "rolled_back",
        }
    }
}

/// The components a verdict record reports it acted on — the `committed` set for a
/// commit, `rolled_back` for a rollback (`verdict` selects the key). `None` when the
/// record does not report the set at all.
fn acted_components(record: &OperationExecution, verdict: NodeVerdict) -> Option<Vec<String>> {
    record
        .result
        .as_ref()?
        .get(verdict.acted_key())?
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
}

/// Validate a §7.14 node-verdict execution record's CONTENT — clock-free. Requires
/// `status == completed` and, when the record reports the acted-on set, that every
/// `expected` component appears in it (catches a verdict that acted on a stale/empty
/// in-trial set — those show up under `skipped`, not `committed`). `verdict` selects
/// the result key.
///
/// Freshness/replay is deliberately NOT judged here: device clocks are not comparable
/// across boots or machines (every boot starts at a floor and ticks, so stamps from
/// different boots overlap and are unordered; a fully-synced device can even lag the
/// orchestrator), so ANY wall-clock comparison false-fails an honest commit — a field
/// occurrence. Tying a record to our request is [`check_verdict`]'s job, by response
/// CORRELATION (nonce echo / unique execution id), never by time. Returns
/// `Err(compact-echo-of-record)` on a content violation.
///
/// Pure (all inputs are values) so the content rules are unit-testable.
fn validate_verdict_record(
    record: &OperationExecution,
    verdict: NodeVerdict,
    expected: &[String],
) -> Result<(), String> {
    if record.status != OperationStatus::Completed {
        return Err(format!(
            "verdict not completed (status={}): {}",
            record.status,
            compact_record(record)
        ));
    }
    // Content check: when the record reports the acted-on set, the components we asked
    // to commit must appear there — catches a verdict that acted on a stale or empty
    // in-trial set (they would show up under `skipped`, not `committed`).
    if let Some(acted) = acted_components(record, verdict) {
        let acted_key = verdict.acted_key();
        for comp in expected {
            if !acted.iter().any(|a| acted_matches(comp, a)) {
                return Err(format!(
                    "expected component {comp:?} absent from {acted_key} {acted:?}: {}",
                    compact_record(record)
                ));
            }
        }
    }
    Ok(())
}

/// Does an acted-on name in a verdict result satisfy an expected SOVD component id?
/// Fielded machine-managers (≤ 2026-08) report the OS BANK-SET id "host-os" where the
/// SOVD component id is "host" — the other bank sets reuse their component id verbatim,
/// so only that one alias exists. Kept until fleet verdicts speak SOVD component ids
/// (the device-side fix); a fixed device reports "host" and never takes the alias arm.
fn acted_matches(expected: &str, acted: &str) -> bool {
    acted == expected || (expected == "host" && acted == "host-os")
}

/// One-line echo of an execution record for error messages (no pretty-print).
fn compact_record(r: &OperationExecution) -> String {
    format!(
        "{{status={}, started_at={}, completed_at={:?}, result={}}}",
        r.status,
        r.started_at,
        r.completed_at,
        r.result
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_string())
    )
}

/// The client replay nonce the device echoed in its verdict record, read from the
/// RAW response JSON — [`OperationExecution`] has no `nonce` field, so component-mgr
/// appends it as a flattened top-level `nonce` (its `sovd/routes.rs` `VerdictExecution`).
/// `None` = an older device that ignores the POST body (no echo).
fn echoed_nonce(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("nonce")?
        .as_str()
        .map(str::to_string)
}

/// Whether a verdict response is trustworthy — CORRELATION (does this record answer
/// OUR request?) layered over the content check. Three-way so [`node_verdict`] knows
/// when a virgin-connection retry could help ([`Retry`](VerdictOutcome::Retry)) versus
/// a terminal outcome ([`Fail`](VerdictOutcome::Fail)).
#[derive(Debug, PartialEq, Eq)]
enum VerdictOutcome {
    /// Correlated to OUR request and content-valid — the commit is real.
    /// `adopted_uncorrelated` marks the old-device fallback (no nonce echo, non-unique
    /// execution id) accepted ONLY on an exact content match; the caller warns.
    Valid { adopted_uncorrelated: bool },
    /// The device echoed a *different* nonce than we sent — a stale/replayed response.
    /// A virgin connection sidesteps a transport-level replay, so retry once.
    Retry(String),
    /// Terminal refusal: a genuinely bad verdict (wrong status / missing component), or
    /// an UNCORRELATED response we cannot tie to our request and cannot adopt.
    Fail(String),
}

/// Decide whether a verdict response answers OUR request — clock-free CORRELATION,
/// then the content check. Device clocks are not comparable across boots/machines, so
/// NO wall-clock comparison is used (that false-failed an honest commit in the field).
///
/// Accept, in order: (1) the device echoed back the `nonce` we sent; (2) a UNIQUE
/// per-POST `execution_id` (it differs from the constant `operation_id`) — the device
/// minted a fresh id for this execution, read as the direct response of our
/// virgin-connection POST. A *mismatched* nonce echo is a replay → retry. Otherwise the
/// response is UNCORRELATED (an old constant-id device that does not echo): with no
/// clock to fall back on, adopt ONLY when the acted-on set EXACTLY equals `expected`
/// (and the caller says so loudly), else refuse and name the missing discriminator.
/// Pure, so the correlation/content rules are unit-testable.
fn check_verdict(
    record: &OperationExecution,
    echoed: Option<&str>,
    sent_nonce: &str,
    verdict: NodeVerdict,
    expected: &[String],
) -> VerdictOutcome {
    // A mismatched nonce echo is the replay symptom — a virgin connection sidesteps the
    // transport-level replay, so retry (never accept a differently-nonced record).
    if matches!(echoed, Some(n) if n != sent_nonce) {
        return VerdictOutcome::Retry(
            "verdict nonce mismatched (stale or replayed response)".to_string(),
        );
    }
    // Correlated iff (1) our nonce echoed back, or (2) a unique per-POST execution id
    // (≠ the constant operation_id) — either ties this record to our request,
    // clock-free (a fresh device mints a fresh id per POST; constant-id devices reuse
    // operation_id). We read the direct response of a virgin-connection POST.
    let nonce_correlated = echoed == Some(sent_nonce);
    let execid_correlated = record.execution_id != record.operation_id;
    if nonce_correlated || execid_correlated {
        return match validate_verdict_record(record, verdict, expected) {
            Ok(()) => VerdictOutcome::Valid {
                adopted_uncorrelated: false,
            },
            Err(e) => VerdictOutcome::Fail(e),
        };
    }
    // Uncorrelated: an old constant-id device that does not echo the nonce. No clock to
    // judge freshness. Adopt ONLY on an exact content match — the acted-on set equals
    // the requested set — leaving the caller to warn; otherwise refuse, naming the
    // missing discriminator.
    let acted = acted_components(record, verdict).unwrap_or_default();
    let exact_match = !expected.is_empty()
        && acted.len() == expected.len()
        && expected
            .iter()
            .all(|e| acted.iter().any(|a| acted_matches(e, a)));
    if record.status == OperationStatus::Completed && exact_match {
        VerdictOutcome::Valid {
            adopted_uncorrelated: true,
        }
    } else {
        VerdictOutcome::Fail(format!(
            "uncorrelated verdict — no nonce echo and a non-unique execution id \
             (execution_id == operation_id), so this record cannot be tied to our \
             request; not adopting (acted-on set is not an exact match): {}",
            compact_record(record)
        ))
    }
}

/// Issue a node-level verdict — the entity-root vendor operation that commits
/// (or rolls back) **every component currently in trial on the node** in one
/// call. This is how a node-reboot campaign step finalizes: the per-component
/// `/updates` sessions are gone after the reboot, so the orchestrator never
/// re-attaches per component — it issues ONE verdict and the node fans it out
/// from NV (the update *session* is the commit unit). Wire:
/// `POST {node}/operations/x-update-commit/executions` (or `x-update-rollback`) with
/// body `{"nonce": …}` (ISO 17978-3 §7.14, at the entity root — the node on a `/v1`
/// node server, see [`Paths::node_level`]). On the legacy tree only, a 404 falls back
/// to `x-update-verdict` with `{"verdict": "commit"|"rollback", "nonce": …}`, then to
/// the legacy x-ota trials op, and a 401/403 falls back the same way while a next op
/// exists — older servers scope the new path as `operations:execute`, which the
/// delegate certificate may not grant (see `NodeVerdict::fallback_op_id`). On `/v1`
/// every such answer is the error.
///
/// A 2xx is necessary but NOT sufficient: the §7.14 execution record in the body is
/// parsed and [`check_verdict`]-checked — clock-free response CORRELATION (the device
/// echoed OUR `nonce`, or minted a unique per-POST `execution_id`) plus the content
/// check ([`validate_verdict_record`]: completed + acted on the `expected` components).
/// Each POST carries a fresh uuid4 `nonce` on a fresh one-off client (a virgin
/// connection), and a nonce-mismatched response is retried ONCE on another fresh
/// connection before failing — the field bug was a transport-level replay a virgin
/// connection sidesteps. An uncorrelated response from an old constant-id device is
/// adopted only on an exact content match (with a warning), else refused. A failed
/// fan-out returns 5xx with the per-component errors; an unparseable body is an error,
/// never a silent log.
async fn node_verdict(
    server_url: &str,
    paths: &Paths,
    verdict: NodeVerdict,
    expected: &[String],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), EngineError> {
    node_verdict_answer(
        server_url,
        paths,
        verdict,
        expected,
        token,
        insecure,
        ca_cert_pem,
    )
    .await?
    .map_err(EngineError::from)
}

/// A node verdict the device answered with a non-2xx status.
pub(crate) struct NodeVerdictRefused {
    op_id: &'static str,
    pub status: reqwest::StatusCode,
    body: String,
}

impl From<NodeVerdictRefused> for EngineError {
    fn from(r: NodeVerdictRefused) -> Self {
        EngineError::FlashFailed {
            component: "node".to_string(),
            message: format!("{}: HTTP {}: {}", r.op_id, r.status, r.body),
        }
    }
}

/// [`node_verdict`], with a non-2xx answer returned as such (`Ok(Err(_))`) for a
/// caller that acts on its status.
async fn node_verdict_answer(
    server_url: &str,
    paths: &Paths,
    verdict: NodeVerdict,
    expected: &[String],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Result<(), NodeVerdictRefused>, EngineError> {
    let base = server_url.trim_end_matches('/');
    let url_for = |op_id: &str| {
        format!(
            "{base}{}",
            paths.node_level(&format!("/operations/{op_id}/executions"))
        )
    };
    // On the legacy tree, the op of the walk that answered: a retry starts there
    // (the walk is not repeated). On `/v1` it is always the per-verdict op.
    #[cfg(feature = "dialect-legacy")]
    let mut op_id = verdict.op_id();
    #[cfg(not(feature = "dialect-legacy"))]
    let op_id = verdict.op_id();
    // Two attempts max: the field bug was a transport-level replay (a pooled
    // connection answering with a PRIOR execution's record). A VIRGIN connection
    // sidesteps it, so a stale/nonce-mismatched first response is retried ONCE.
    const MAX_ATTEMPTS: usize = 2;
    let mut last_retry_reason = String::new();
    for attempt in 1..=MAX_ATTEMPTS {
        // A fresh one-off client per attempt = a virgin connection pool: no
        // pooled/desynced connection is reused (the retry's whole point).
        let client = build_verdict_client(insecure, ca_cert_pem, op_id)?;
        // Unique per POST — the device echoes it verbatim in the execution record,
        // so a matching echo proves the record answers THIS request, not a replay.
        let nonce = uuid::Uuid::new_v4().to_string();
        // The per-verdict op carries only the nonce; `x-update-verdict` and the legacy
        // op take the verdict word too (the legacy op ignores it).
        let post = |op_id: &str| {
            #[cfg(feature = "dialect-legacy")]
            let payload = if op_id == verdict.op_id() {
                serde_json::json!({ "nonce": nonce })
            } else {
                serde_json::json!({ "verdict": verdict.word(), "nonce": nonce })
            };
            #[cfg(not(feature = "dialect-legacy"))]
            let payload = serde_json::json!({ "nonce": nonce });
            client
                .post(url_for(op_id))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(payload.to_string())
        };
        let answer = send_node_request(post(op_id), token, op_id).await?;
        // The old-server walk is the legacy tree's; on `/v1` the first answer stands.
        #[cfg(feature = "dialect-legacy")]
        let answer = if paths.is_v1() {
            answer
        } else {
            let (answered, walked) =
                walk_old_verdict_ops(verdict, op_id, answer, &post, token).await?;
            op_id = answered;
            walked
        };
        let (status, body) = answer;
        if !status.is_success() {
            return Ok(Err(NodeVerdictRefused {
                op_id,
                status,
                body,
            }));
        }
        let record: OperationExecution =
            serde_json::from_str(&body).map_err(|e| EngineError::FlashFailed {
                component: "node".to_string(),
                message: format!(
                    "{op_id}: verdict response is not an execution record ({e}): {body}"
                ),
            })?;
        let echoed = echoed_nonce(&body);
        match check_verdict(&record, echoed.as_deref(), &nonce, verdict, expected) {
            VerdictOutcome::Valid {
                adopted_uncorrelated,
            } => {
                if adopted_uncorrelated {
                    warn!(
                        op = op_id,
                        "adopted an UNCORRELATED verdict on exact content match (device does not \
                         echo nonces and reuses the execution id) — upgrade the device for \
                         replay-proof commits"
                    );
                } else {
                    info!(op = op_id, "node-level verdict correlated and applied");
                }
                return Ok(Ok(()));
            }
            VerdictOutcome::Fail(message) => {
                return Err(EngineError::FlashFailed {
                    component: "node".to_string(),
                    message: format!("{op_id}: {message}"),
                });
            }
            VerdictOutcome::Retry(reason) => {
                last_retry_reason = reason;
                if attempt < MAX_ATTEMPTS {
                    warn!(
                        op = op_id,
                        reason = %last_retry_reason,
                        "verdict nonce mismatched (likely replayed) — retrying once on a fresh connection"
                    );
                }
            }
        }
    }
    Err(EngineError::FlashFailed {
        component: "node".to_string(),
        message: format!("{op_id}: {last_retry_reason} (persisted after a fresh-connection retry)"),
    })
}

/// Transitional, legacy tree only: older hosts answer 404 — or 401/403, scoping the
/// new path as `operations:execute` — on the newer verdict ops (see
/// `NodeVerdict::fallback_op_id`); walk to the next op until one answers otherwise or
/// none is left. Returns the op that gave `answer`. Every op answers the same record
/// shape. Remove with the x-ota retirement.
#[cfg(feature = "dialect-legacy")]
async fn walk_old_verdict_ops(
    verdict: NodeVerdict,
    mut op_id: &'static str,
    (mut status, mut body): (reqwest::StatusCode, String),
    post: &(dyn Fn(&str) -> reqwest::RequestBuilder + Sync),
    token: &str,
) -> Result<(&'static str, (reqwest::StatusCode, String)), EngineError> {
    loop {
        let refused =
            status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN;
        if status != reqwest::StatusCode::NOT_FOUND && !refused {
            break;
        }
        let Some(next) = verdict.fallback_op_id(op_id) else {
            break;
        };
        if refused {
            warn!(
                from = op_id,
                op = next,
                "node verdict op refused ({status}) — falling back"
            );
        } else {
            info!(
                from = op_id,
                op = next,
                "node verdict op not served (404) — falling back"
            );
        }
        op_id = next;
        (status, body) = send_node_request(post(op_id), token, op_id).await?;
    }
    Ok((op_id, (status, body)))
}

/// Build a one-off reqwest client for a node-verdict POST — the same CA-trust seam
/// as the SovdClient/FlashClient builders: pin the given root when set, else fall
/// back to skip-verify (`insecure`). One fresh client per verdict attempt yields a
/// virgin connection pool, the retry's defence against a pooled-connection replay.
fn build_verdict_client(
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
    op_id: &str,
) -> Result<reqwest::Client, EngineError> {
    let builder = reqwest::Client::builder();
    let builder = match ca_cert_pem {
        Some(pem) => {
            builder.add_root_certificate(reqwest::Certificate::from_pem(pem).map_err(|e| {
                EngineError::FlashFailed {
                    component: "node".to_string(),
                    message: format!("{op_id}: parse ca_cert_pem: {e}"),
                }
            })?)
        }
        None => builder.danger_accept_invalid_certs(insecure),
    };
    builder.build().map_err(|e| EngineError::FlashFailed {
        component: "node".to_string(),
        message: format!("{op_id}: build client: {e}"),
    })
}

/// Commit every in-trial component on the node in one verdict. `expected` are the
/// component ids that must appear in the record's `committed` set (empty ⇒ the manual
/// verb, correlation + completed status still enforced, no per-component content).
pub async fn commit_node_trials(
    server_url: &str,
    paths: &Paths,
    expected: &[String],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), EngineError> {
    node_verdict(
        server_url,
        paths,
        NodeVerdict::Commit,
        expected,
        token,
        insecure,
        ca_cert_pem,
    )
    .await
}

/// [`rollback_node_trials`], with a non-2xx answer returned as such.
pub(crate) async fn rollback_node_trials_answer(
    server_url: &str,
    paths: &Paths,
    expected: &[String],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<Result<(), NodeVerdictRefused>, EngineError> {
    node_verdict_answer(
        server_url,
        paths,
        NodeVerdict::Rollback,
        expected,
        token,
        insecure,
        ca_cert_pem,
    )
    .await
}

/// Roll back every in-trial component on the node in one verdict. `expected` are
/// the component ids that must appear in the record's `rolled_back` set.
pub async fn rollback_node_trials(
    server_url: &str,
    paths: &Paths,
    expected: &[String],
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(), EngineError> {
    node_verdict(
        server_url,
        paths,
        NodeVerdict::Rollback,
        expected,
        token,
        insecure,
        ca_cert_pem,
    )
    .await
}

/// Trigger a per-component restart via `PUT components/{id}/status/restart`
/// (used for `ResetKind::Local`). Does NOT wait for activation. A call that dies
/// at the connect level (the restart took the server down before the response
/// flushed) is the restart happening, as on the node path: the caller's witness
/// wait stays the arbiter. `Ok(true)`: the server answered the restart with
/// success; `Ok(false)`: the call died at the connect level.
pub async fn trigger_local_restart(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    gateway_id: Option<&str>,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<bool, EngineError> {
    let flash_client = build_flash_client(
        server_url,
        paths,
        component_id,
        gateway_id,
        token,
        insecure,
        ca_cert_pem,
    )?;
    info!(component = %component_id, "resetting ECU");
    match flash_client.ecu_reset("hard").await {
        Ok(_) => Ok(true),
        Err(FlashError::Http(e)) => {
            info!(
                component = %component_id,
                error = %e,
                "restart request did not return — server likely restarted mid-request; \
                 verifying via the restart witness"
            );
            Ok(false)
        }
        Err(e) => Err(EngineError::FlashFailed {
            component: component_id.to_string(),
            message: format!("reset: {e}"),
        }),
    }
}

/// Read a component's declared `reset_kind` off the `/updates` wire (the
/// `x-ota-reset-kind` vendor field SOVDd captures at register time) and whether
/// the update is already in effect (`x-update.state` `EXECUTED`: activated,
/// awaiting its verdict). Servers that omit the kind deserialise to `Local`; a
/// status without `x-update` is not in effect.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_reset_kind(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    gateway_id: Option<&str>,
    update_id: &str,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<(sovd_core::ResetKind, bool), EngineError> {
    let flash_client = build_flash_client(
        server_url,
        paths,
        component_id,
        gateway_id,
        token,
        insecure,
        ca_cert_pem,
    )?;
    flash_client
        .attach(update_id)
        .await
        .map_err(|e| EngineError::FlashFailed {
            component: component_id.to_string(),
            message: format!("attach: {e}"),
        })?;
    let status = flash_client
        .spec_status()
        .await
        .map_err(|e| EngineError::FlashFailed {
            component: component_id.to_string(),
            message: format!("spec_status: {e}"),
        })?;
    let in_effect = status
        .x_update
        .as_ref()
        .is_some_and(|x| x.state.eq_ignore_ascii_case("executed"));
    Ok((status.reset_kind.unwrap_or_default(), in_effect))
}

/// Build a `FlashClient` for a component on the engine's resolved `paths`,
/// bearing `token` when non-empty.
/// `insecure` skips TLS certificate verification on the device endpoint (the
/// `curl -k` equivalent); `false` is byte-identical to the prior `for_sovd*`
/// constructors (full verification). `ca_cert_pem`, when `Some`, instead pins
/// that PEM CA root for the device leaf (the verifying counterpart to
/// `insecure`); `None` keeps the `insecure` behaviour.
pub(crate) fn build_flash_client(
    server_url: &str,
    paths: &Paths,
    component_id: &str,
    gateway_id: Option<&str>,
    token: &str,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> Result<FlashClient, EngineError> {
    let mut builder = FlashConfig::builder(server_url)
        .paths(paths.clone())
        .component_id(component_id)
        .insecure(insecure)
        .ca_cert_pem(ca_cert_pem.map(|c| c.to_vec()));
    if let Some(gw) = gateway_id {
        builder = builder.gateway_id(gw);
    }
    if !token.is_empty() {
        builder = builder.bearer(token);
    }
    FlashClient::new(builder.build()).map_err(|e| EngineError::Sovd {
        component: component_id.to_string(),
        message: format!("flash client: {e}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- staged_part_digests: the per-part resume present set -----------------

    #[test]
    fn staged_part_digests_reads_this_components_inactive_images() {
        let state: NodeUpdateStateProbe = serde_json::from_value(serde_json::json!({
            "phase": "Staging",
            "banks": [
                { "id": "other", "active": null,
                  "inactive": { "images": { "a": { "size": 1, "sha256": "11" } }, "sealed": true } },
                { "id": "vm1", "active": null,
                  "inactive": { "images": {
                      "a": { "size": 1, "sha256": "AA" },
                      "b": { "size": 2, "sha256": "bb" } }, "sealed": false } },
                { "id": "idle", "active": null, "inactive": null },
            ],
        }))
        .unwrap();
        let vm1 = staged_part_digests(&state, "vm1");
        assert_eq!(
            vm1,
            HashSet::from(["aa".to_string(), "bb".to_string()]),
            "unsealed parts count, digests lowercased, other components ignored"
        );
        assert!(
            staged_part_digests(&state, "idle").is_empty(),
            "inactive: null"
        );
        assert!(
            staged_part_digests(&state, "absent").is_empty(),
            "no bank entry"
        );
    }

    #[test]
    fn staged_part_digests_is_empty_without_banks() {
        // A server predating `banks[]` still parses; nothing counts as staged.
        let state: NodeUpdateStateProbe =
            serde_json::from_value(serde_json::json!({ "phase": "Idle" })).unwrap();
        assert!(staged_part_digests(&state, "vm1").is_empty());
    }

    // --- manifest_part_digests: the per-part resume lookup keys ---------------

    /// A signed manifest with components `(id, uri, digest byte)`.
    fn parts_manifest(parts: &[(&[&str], &str, u8)]) -> sumo_onboard::Manifest {
        use sumo_offboard::image_builder::{ComponentSpec, MultiComponentBuilder};
        use sumo_offboard::keygen;
        let key = keygen::generate_signing_key(keygen::ES256).unwrap();
        let mut builder = MultiComponentBuilder::new()
            .sequence_number(1)
            .signing_time(1_700_000_000);
        for (id, uri, n) in parts {
            builder = builder.add_component(ComponentSpec {
                id: id.iter().map(|s| s.to_string()).collect(),
                digest: vec![*n; 32],
                size: 4,
                uri: uri.to_string(),
                encryption_info: None,
            });
        }
        let envelope = builder.build(&key).unwrap();
        classify_manifest(&envelope, &key.public_key_bytes())
            .unwrap()
            .1
    }

    #[test]
    fn manifest_part_digests_keys_by_last_component_id_segment() {
        // Content-addressed component uris (as a tower-built envelope carries):
        // the part name still comes from the component id, never the uri.
        let outer_a = format!("sha256:{}", "01".repeat(32));
        let outer_b = format!("sha256:{}", "02".repeat(32));
        let m = parts_manifest(&[
            (&["vm1", "kernel"], &outer_a, 0xaa),
            (&["vm1", "rootfs.img"], &outer_b, 0xbb),
        ]);
        assert_eq!(
            manifest_part_digests(&m),
            HashMap::from([
                ("kernel".to_string(), "aa".repeat(32)),
                ("rootfs.img".to_string(), "bb".repeat(32)),
            ])
        );
        assert_eq!(
            manifest_uri_digests(&m),
            HashMap::from([(outer_a, "aa".repeat(32)), (outer_b, "bb".repeat(32))])
        );
    }

    // --- witness_decision: the pure, fail-closed reboot-witness verdict -------

    #[test]
    fn node_boot_id_transition_passes() {
        assert_eq!(
            witness_decision(
                Some("A"),
                Some("B"),
                None,
                None,
                true,
                false,
                WitnessKind::RebootAndReady
            ),
            Witness::PassNodeBootId
        );
    }

    #[test]
    fn heartbeat_boot_id_transition_passes() {
        assert_eq!(
            witness_decision(
                None,
                None,
                Some(1),
                Some(2),
                true,
                false,
                WitnessKind::RebootAndReady
            ),
            Witness::PassHeartbeatBootId
        );
    }

    #[test]
    fn both_baselines_none_and_no_transition_never_passes() {
        // The vacuous-pass hole, closed: no boot-id baseline, server up, no
        // down→up ⇒ keep waiting (times out) — never a pass.
        assert_eq!(
            witness_decision(
                None,
                None,
                None,
                None,
                true,
                false,
                WitnessKind::RebootAndReady
            ),
            Witness::NotYet
        );
        // A boot id that merely *appears* (None→Some) is not a transition either.
        assert_eq!(
            witness_decision(
                None,
                Some("A"),
                None,
                Some(1),
                true,
                false,
                WitnessKind::RebootAndReady
            ),
            Witness::NotYet
        );
    }

    #[test]
    fn unchanged_boot_ids_do_not_pass() {
        assert_eq!(
            witness_decision(
                Some("A"),
                Some("A"),
                Some(1),
                Some(1),
                true,
                false,
                WitnessKind::RebootAndReady
            ),
            Witness::NotYet
        );
    }

    #[test]
    fn connect_fail_then_up_passes_but_only_when_ready() {
        // down observed earlier this wait + now ready ⇒ down→up pass.
        assert_eq!(
            witness_decision(
                None,
                None,
                None,
                None,
                true,
                true,
                WitnessKind::RebootAndReady
            ),
            Witness::PassDownUp
        );
        // down observed but not yet ready ⇒ keep waiting (no vacuous pass).
        assert_eq!(
            witness_decision(
                None,
                None,
                None,
                None,
                false,
                true,
                WitnessKind::RebootAndReady
            ),
            Witness::NotYet
        );
    }

    #[test]
    fn not_ready_never_passes_even_with_a_boot_id_transition() {
        assert_eq!(
            witness_decision(
                Some("A"),
                Some("B"),
                Some(1),
                Some(2),
                false,
                true,
                WitnessKind::RebootAndReady
            ),
            Witness::NotYet
        );
    }

    #[test]
    fn post_202_connect_fail_then_node_rotation_passes() {
        // The field sequence: a first post-202 poll fails at the connect level
        // (server mid-respawn) ⇒ saw_down; a later poll answers ready with a
        // rotated node_boot_id ⇒ PassNodeBootId (the stronger witness wins over
        // the down→up fallback). The loop continues across the down-window.
        assert_eq!(
            witness_decision(
                Some("old"),
                Some("new"),
                None,
                None,
                true,
                true,
                WitnessKind::RebootAndReady
            ),
            Witness::PassNodeBootId
        );
    }

    // --- witness_decision, RebootOnly: the Removal (disable) witness -----------

    #[test]
    fn removal_witness_passes_on_node_rotation_without_ready() {
        // The field bug: a disabled component never reports `ready` again, so the
        // ready-conjunct rule burned the whole activation budget on every run.
        assert_eq!(
            witness_decision(
                Some("old"),
                Some("new"),
                None,
                None,
                false,
                false,
                WitnessKind::RebootOnly
            ),
            Witness::PassNodeBootId
        );
    }

    #[test]
    fn removal_witness_without_node_rotation_never_passes() {
        // Fail-closed, same as ever: no rotated node nonce ⇒ no witness. The
        // readiness-bound signals (heartbeat boot_id, down→up) do NOT stand in
        // for it — a removed component cannot produce them honestly.
        assert_eq!(
            witness_decision(
                Some("same"),
                Some("same"),
                Some(1),
                Some(2),
                true,
                true,
                WitnessKind::RebootOnly
            ),
            Witness::NotYet
        );
        assert_eq!(
            witness_decision(None, None, None, None, true, true, WitnessKind::RebootOnly),
            Witness::NotYet
        );
    }

    #[test]
    fn witness_timeout_reason_names_the_missing_witness() {
        // Repeated connect-fail-until-deadline ends the wait with a NAMED reason,
        // never a propagated read error.
        let no_baseline = witness_timeout_reason(false, false, WitnessKind::RebootAndReady);
        assert!(no_baseline.contains("node_boot_id absent on the wire"));
        assert!(no_baseline.contains("no down→up transition observed"));
        let down_but_not_ready = witness_timeout_reason(true, true, WitnessKind::RebootAndReady);
        assert!(down_but_not_ready.contains("never rotated"));
        assert!(down_but_not_ready.contains("never came back ready"));
        // A removal witness names only the half it uses.
        let removal = witness_timeout_reason(true, true, WitnessKind::RebootOnly);
        assert!(removal.contains("never rotated"));
        assert!(!removal.contains("down→up"));
    }

    // --- is_connect_level: the down-half classifier ---------------------------

    #[test]
    fn connect_level_errors_count_as_down() {
        assert!(is_connect_level(&SovdClientError::ConnectionFailed(
            "refused".into()
        )));
        assert!(is_connect_level(&SovdClientError::Timeout));
        assert!(is_connect_level(&SovdClientError::IoError(
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused")
        )));
    }

    #[test]
    fn a_5xx_response_does_not_count_as_down() {
        // A 5xx is a RESPONSE — the server is up, just erroring. NOT down.
        assert!(!is_connect_level(&SovdClientError::ServerError {
            status: 503,
            message: "unavailable".into()
        }));
        // A body that will not parse is also a response ⇒ up, not down.
        assert!(!is_connect_level(&SovdClientError::ParseError(
            "bad json".into()
        )));
    }

    // --- validate_verdict_record: CONTENT only (status + acted-on set), no clock ----

    fn record(status: OperationStatus, result: Option<serde_json::Value>) -> OperationExecution {
        OperationExecution {
            // execution_id == operation_id ⇒ a constant-id device (pre-3b436b3); the
            // correlation tests set a distinct execution_id for the unique-id case.
            execution_id: "x-update-commit".into(),
            operation_id: "x-update-commit".into(),
            status,
            result,
            error: None,
            started_at: "2026-01-01T00:00:00Z".into(),
            // Timestamps are display-only now — they never gate acceptance.
            completed_at: Some("2026-01-01T00:00:00Z".into()),
        }
    }

    #[test]
    fn completed_verdict_with_expected_committed_passes() {
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm1", "vm2"], "skipped": [] })),
        );
        assert!(validate_verdict_record(&rec, NodeVerdict::Commit, &["vm1".to_string()]).is_ok());
    }

    #[test]
    fn wrong_status_fails() {
        let rec = record(OperationStatus::Failed, None);
        let err = validate_verdict_record(&rec, NodeVerdict::Commit, &[]).unwrap_err();
        assert!(err.contains("not completed"), "got: {err}");
    }

    #[test]
    fn missing_component_in_committed_fails() {
        // vm1 was skipped, not committed — a stale/empty in-trial set.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm2"], "skipped": ["vm1"] })),
        );
        let err =
            validate_verdict_record(&rec, NodeVerdict::Commit, &["vm1".to_string()]).unwrap_err();
        assert!(
            err.contains("vm1") && err.contains("committed"),
            "got: {err}"
        );
    }

    #[test]
    fn rollback_verdict_reads_rolled_back() {
        // The acted-on key comes from the verdict: a rollback record reports `rolled_back`.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "rolled_back": ["vm1"], "skipped": [] })),
        );
        assert_eq!(
            acted_components(&rec, NodeVerdict::Rollback),
            Some(vec!["vm1".to_string()])
        );
        assert!(validate_verdict_record(&rec, NodeVerdict::Rollback, &["vm1".to_string()]).is_ok());
    }

    #[test]
    fn rollback_verdict_rejects_a_committed_only_record() {
        // A rollback answered with `committed` did not roll anything back.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm1"], "rolled_back": [], "skipped": [] })),
        );
        let err =
            validate_verdict_record(&rec, NodeVerdict::Rollback, &["vm1".to_string()]).unwrap_err();
        assert!(
            err.contains("vm1") && err.contains("rolled_back"),
            "got: {err}"
        );
    }

    // --- check_verdict: clock-free response correlation ----------------------------

    /// A record with a UNIQUE per-POST execution id (≠ operation_id) — a 3b436b3+
    /// device. `committed` carries the acted-on set.
    fn unique_record(committed: &[&str]) -> OperationExecution {
        let mut rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": committed, "skipped": [] })),
        );
        rec.execution_id = "a3f1e9c2-unique-per-post".into();
        rec
    }

    #[test]
    fn nonce_echoed_and_matching_is_valid() {
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm1"], "skipped": [] })),
        );
        assert_eq!(
            check_verdict(
                &rec,
                Some("n1"),
                "n1",
                NodeVerdict::Commit,
                &["vm1".to_string()]
            ),
            VerdictOutcome::Valid {
                adopted_uncorrelated: false
            }
        );
    }

    #[test]
    fn nonce_echoed_but_mismatched_retries() {
        // A DIFFERENT echoed nonce is a replayed response → retry, even though status +
        // content would otherwise pass. This is the transport-replay field bug.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm1"], "skipped": [] })),
        );
        assert!(matches!(
            check_verdict(
                &rec,
                Some("other"),
                "n1",
                NodeVerdict::Commit,
                &["vm1".to_string()]
            ),
            VerdictOutcome::Retry(_)
        ));
    }

    #[test]
    fn unique_execution_id_correlates_without_a_nonce_echo() {
        // No nonce echo, but the device minted a unique per-POST execution id → the
        // record is our direct response (rule 2), accepted on content.
        let rec = unique_record(&["vm1"]);
        assert_eq!(
            check_verdict(&rec, None, "n1", NodeVerdict::Commit, &["vm1".to_string()]),
            VerdictOutcome::Valid {
                adopted_uncorrelated: false
            }
        );
    }

    #[test]
    fn host_os_bank_set_alias_satisfies_expected_host() {
        // Fielded machine-managers report the OS BANK-SET id "host-os" where the SOVD
        // component id is "host" (the field failure of 2026-08-17). The dated alias
        // accepts it — on a correlated record and on the uncorrelated exact-match path.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["host-os"], "skipped": ["vm1"] })),
        );
        assert_eq!(
            check_verdict(
                &rec,
                Some("n1"),
                "n1",
                NodeVerdict::Commit,
                &["host".to_string()]
            ),
            VerdictOutcome::Valid {
                adopted_uncorrelated: false
            }
        );
        // Uncorrelated old device, exact set via the alias: adopted (loudly).
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["host-os"], "skipped": [] })),
        );
        assert_eq!(
            check_verdict(&rec, None, "n1", NodeVerdict::Commit, &["host".to_string()]),
            VerdictOutcome::Valid {
                adopted_uncorrelated: true
            }
        );
        // The alias is one-way and specific: "host-os" expected is NOT satisfied by
        // "host", and no other component gets an alias.
        assert!(!acted_matches("host-os", "host"));
        assert!(!acted_matches("vm1", "vm1-os"));
    }

    #[test]
    fn uncorrelated_constant_id_is_adopted_only_on_exact_content_match() {
        // Old constant-id device (execution_id == operation_id), no nonce echo → cannot
        // be correlated. Adopt ONLY when the acted-on set EXACTLY equals the request.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm1", "vm2"], "skipped": [] })),
        );
        assert_eq!(
            check_verdict(
                &rec,
                None,
                "n1",
                NodeVerdict::Commit,
                &["vm1".to_string(), "vm2".to_string()],
            ),
            VerdictOutcome::Valid {
                adopted_uncorrelated: true
            }
        );
    }

    #[test]
    fn uncorrelated_constant_id_without_exact_match_is_refused() {
        // Uncorrelated + the acted-on set is not an exact match ⇒ refuse, naming the gap.
        let rec = record(
            OperationStatus::Completed,
            // committed a DIFFERENT set than requested.
            Some(serde_json::json!({ "committed": ["vm2"], "skipped": ["vm1"] })),
        );
        match check_verdict(&rec, None, "n1", NodeVerdict::Commit, &["vm1".to_string()]) {
            VerdictOutcome::Fail(msg) => assert!(msg.contains("uncorrelated"), "got: {msg}"),
            other => panic!("expected Fail(uncorrelated), got {other:?}"),
        }
    }

    #[test]
    fn nonce_match_but_bad_status_is_a_hard_fail() {
        // A matching nonce correlates, but a non-completed verdict is still a genuine
        // failure — Fail, never Retry (a fresh connection can't fix it).
        let rec = record(OperationStatus::Failed, None);
        assert!(matches!(
            check_verdict(&rec, Some("n1"), "n1", NodeVerdict::Commit, &[]),
            VerdictOutcome::Fail(_)
        ));
    }

    #[test]
    fn correlated_but_missing_expected_component_fails_on_content() {
        // Correlated (nonce match), but the expected component is absent from committed
        // → a hard content failure, never accepted.
        let rec = record(
            OperationStatus::Completed,
            Some(serde_json::json!({ "committed": ["vm2"], "skipped": ["vm1"] })),
        );
        assert!(matches!(
            check_verdict(
                &rec,
                Some("n1"),
                "n1",
                NodeVerdict::Commit,
                &["vm1".to_string()]
            ),
            VerdictOutcome::Fail(_)
        ));
    }

    #[test]
    fn echoed_nonce_reads_the_flattened_top_level_field() {
        // component-mgr flattens OperationExecution + appends a top-level `nonce`.
        let body = r#"{"execution_id":"e","operation_id":"o","status":"completed","started_at":"t","nonce":"abc"}"#;
        assert_eq!(echoed_nonce(body).as_deref(), Some("abc"));
        // No nonce field (old device) → None.
        let body_no =
            r#"{"execution_id":"e","operation_id":"o","status":"completed","started_at":"t"}"#;
        assert_eq!(echoed_nonce(body_no), None);
    }

    // --- abort_update_session: the DELETE's refusal ----------------------------

    /// A server answering every request with `status`; its base URL.
    async fn serve_status(status: u16) -> String {
        let status = axum::http::StatusCode::from_u16(status).unwrap();
        let app = axum::Router::new().fallback(move || async move { status });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    #[cfg(feature = "dialect-v1")]
    #[tokio::test]
    async fn abort_405_on_v1_says_the_update_is_still_executing() {
        // `/v1` refuses to DELETE an update in its execute phase (405): still an
        // error, named as such.
        let url = serve_status(405).await;
        let paths = Paths::v1(Some("hpc".into()));
        let err = abort_update_session(&url, &paths, "vm1", None, "u1", "", false, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("HTTP 405") && err.contains("still in its execute phase"),
            "{err}"
        );
    }

    #[cfg(feature = "dialect-legacy")]
    #[tokio::test]
    async fn abort_405_on_legacy_is_a_plain_error() {
        let url = serve_status(405).await;
        let err = abort_update_session(&url, &Paths::legacy(), "vm1", None, "u1", "", false, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.ends_with("abort session: HTTP 405 Method Not Allowed"),
            "{err}"
        );
    }
}

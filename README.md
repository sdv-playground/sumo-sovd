# sumo-sovd — SUIT Campaign Orchestrator over SOVD

Bridges the [SUIT manifest ecosystem](https://github.com/tr-sdv-sandbox/sumo-rs) with [SOVD diagnostic servers](https://github.com/sdv-playground/SOVDd) for multi-ECU firmware update campaigns.

## Architecture

```
Fleet Backend → [L1 campaign manifest + L2 image manifests + firmware]
     ↓
sumo-sovd-orchestrator
     ↓ for each campaign step (manifest-driven ordering):
     ↓   1. Transfer: per ECU register the update, upload, PUT prepare
     ↓   2. Arm: once every ECU of the step is prepared, PUT execute each
     ↓   3. Reset ECUs
     ↓   4. Wait for activation (poll)
     ↓
     ↓ All ECUs in trial → health check → commit all or rollback all
     ↓
SOVD Servers (vm-mgr, SOVDd, etc.)
```

SOVD writes carry a JWT bearer (the flash engine's `TokenSource` seam);
UDS session/security unlock happens transparently server-side in the
SOVD server. There is no client-side seed/key choreography.

Verdicts use the x-update verbs (`x-update-commit`, `x-update-rollback`)
and the node update state `x-update-state`; this needs sumo v0.1.19+ on the
node and SOVDd v0.1.2+. Until the x-ota retirement, a 404 on an x-update
route falls back to the older route (a node verdict tries `x-update-verdict`,
then the x-ota op), so older hosts keep working. A node verdict refused
with 401/403 falls back the same way while an older op remains, since
older servers scope the new verdict path as `operations:execute`, which
the delegate certificate may not grant.

Staging resumes per part: after the manifest, the engine reads the
component's staging bank from `x-update-state` (`banks[].inactive.images`)
and uploads only the payloads whose digest is not already there, so an
interrupted rollout does not re-send what the node already holds. A `#<part>`
payload takes its digest from the manifest component whose id ends in
`<part>` (the component's own uri may be a content address).

## Key Concepts

- **Campaign manifest (L1)**: Declares which ECUs get which firmware, in what order. The manifest's SUIT command sequences (`install`, `validate`, `invoke`) program the update flow.
- **Image manifest (L2)**: Per-ECU firmware with digest, encryption info, security_version. Can be SUIT envelopes or opaque firmware binaries.
- **Security version**: Separate from sequence number. Enables A/B fleet testing — different versions with the same security floor are freely interchangeable. Only security-critical updates bump the floor.
- **CRL manifests**: Policy-only manifests (no firmware) that raise the security floor, permanently blocking vulnerable versions.
- **Atomic campaign**: All ECUs flash to trial before any commits. On failure, already-activated ECUs are automatically rolled back.

## Manifest-Driven Flow

The orchestrator reads the L1 manifest's SUIT command sequences to determine behavior:

| Manifest type | install seq | invoke seq | Orchestrator flow |
|---|---|---|---|
| Firmware campaign | process-dependency per ECU | directive-invoke per ECU | Flash all → trial → commit/rollback |
| CRL / policy | — | — | Apply floor immediately |

## Usage

### Run campaign tests

```bash
# Requires vm-mgr and SOVDd built
./run-tests.sh
```

### Programmatic

```rust
use sumo_sovd_orchestrator::campaign::*;

let orchestrator = CampaignOrchestrator::new(CampaignConfig {
    server_url: "http://localhost:4000".into(),
    trust_anchor: std::fs::read("signing.pub")?,
    use_validated_flow: false,
    // SOVD writes carry a JWT bearer; the server unlocks itself (UDS) on a
    // valid token. None → unauthenticated (device may not enforce auth yet).
    sovd_token: Some(jwt),
    insecure: false,
})
// The SOVD tree to speak; default `Dialect::default()` (legacy when built in).
.with_dialect(Dialect::V1);

// Flash all ECUs to trial
let result = orchestrator.flash_all(vec![
    EcuTarget {
        component_id: "os1".into(),
        gateway_id: Some("vehicle_gateway".into()),
        manifest: suit_envelope,
        payloads: vec![],
    },
]).await?;

// Health check... then commit or rollback
orchestrator.commit_all(&result.ecus).await?;
```

### SOVD dialect

A device serves the legacy tree (`/vehicle/v1`, flat) and/or the ISO 17978-3
tree (`/v1`; on a node server hierarchical, its members at
`/v1/components/{node}/subcomponents/{id}`). The engine speaks one of them,
chosen per engine (`FlashEngine::with_dialect`, `CampaignOrchestrator::with_dialect`,
`--dialect legacy|v1` or `SUMO_SOVD_DIALECT` on the CLIs); on `/v1` it discovers
the node once and sends every request in its form. There is no fallback between
the trees, and the old-server fallbacks (`x-ota-update-state`, `x-update-verdict`,
the `x-ota-*-trials` ops) are the legacy tree's only.

On `/v1` the device states how each update is settled, and the engine follows
it (SOVDd's `docs/x-update.md`, needs `sovd-client` from SOVDd v0.1.18): an
update whose `x-update.verdict_scope` is `node` is a member of the node
transaction and is settled only by the node operation
(`{node}/operations/x-update-commit|x-update-rollback/executions`), once for all
members of a commit or rollback; one with scope `update` takes its own
`x-update-commit` / `x-update-rollback`. The scope is read off the update's
status, else off the component's `capabilities.x-update.verdict_scope`; a
device that states neither keeps the older rule (`force_ecu_reset` picks the
node verdict). This holds for the commit and rollback after the restart, for the
rollback of already executed updates when a later execute fails (a node rollback
refused 409 while the failing update is still executing is sent again once it
waits for a verdict), and for the recovery of a trial left pending (one node
rollback per staging run instead of `x-ota-force-rollback`). Every `/v1` execute
is orchestrated, so an application or removal update can wait for a verdict
too: it is reported `Activated` (in trial) until `commit_all` / `rollback_all`
settle it. A scope the engine does not know fails the verdict before anything is
sent. The legacy tree is unchanged.

Within a step the engine follows the device protocol's orchestrator sequence
(SOVDd's `docs/x-update.md`): it registers, uploads and prepares every update
of the step, and only then executes each, in plan order. The device refuses to
register or upload an update on a node that owes an activation reboot, so no
registration may follow an execute that arms one. A failure before the first
execute arms nothing: every update the step registered is aborted (`DELETE`),
none rolled back. A failed execute rolls back the executed updates and aborts
the rest.

Each crate has the Cargo features `dialect-legacy` and `dialect-v1` (both
default), forwarded to `sovd-client`. A build with one of them leaves the other
tree out entirely, e.g. `cargo build --no-default-features --features dialect-v1`.

## Multi-ECU Simulation

```bash
cd simulations/multi-ecu && ./start.sh
```

Launches:
- SOVDd gateway (port 4000) aggregating:
  - `os1` → vm-mgr SOVD proxy (port 4001)
  - `engine_ecu` → UDS ECU on vcan1
  - `body_ecu` → UDS ECU on vcan1

## Test Results (6/6 passing)

| Test | Description |
|------|-------------|
| 1 | Flash os1 v1.0.0 and commit |
| 2 | A/B test — v1.1.0 then downgrade to v1.0.0 (same security floor) |
| 3 | Flash v1.2.0 then rollback (no commit) |
| 4 | Reinstall same version |
| 5 | Multi-ECU campaign: os1 (SUIT) + engine_ecu (UDS) together |
| 6 | CRL floor bump → v1.0.0 rejected → v1.2.0-secver2 accepted |

## Related Projects

- [sumo-rs](https://github.com/tr-sdv-sandbox/sumo-rs) — SUIT manifest library (codec, crypto, onboard, offboard, processor)
- [SOVDd](https://github.com/sdv-playground/SOVDd) — SOVD diagnostic server
- [vm-mgr](https://github.com/sdv-playground/vm-mgr) — VM lifecycle manager with SUIT + SOVD
- [SOVD Explorer](https://github.com/skarlsson/SOVD-explorer) — Diagnostic GUI
- [SUMO specs](https://github.com/tr-sdv-sandbox/sumo) — Specifications and test vectors

## License

Apache-2.0. See [LICENSE](LICENSE).

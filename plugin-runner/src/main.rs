//! Test-only Runner: explicit guarded socket smoke, no production daemon.
//! Five fixed *synthetic* components are compiled from local trusted fixtures:
//! an import-free instantiate probe, CRM/extension WIT exports and one\n//! strictly mediated WIT Core contact-read import.
//! Neither can access host files, network, Core data, grants or secrets.
use postmaster_plugin_runner::{LoadedPlugin, RunnerEngine, SandboxLimits, VerifiedWasm, ipc};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::io::{self, Read, Write};
use postmaster_plugin_runner::MAX_COMPONENT_BYTES;
use wasmtime::{Error, Result};

const MINIMAL_COMPONENT: &[u8] = b"\0asm\r\0\x01\0";

fn loaded_runner() -> Result<(RunnerEngine, String)> {
    let digest = format!("{:x}", Sha256::digest(MINIMAL_COMPONENT));
    let mut runner = RunnerEngine::new(SandboxLimits::default())?;
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.smoke",
        installation_id: "inst_smoke123",
        expected_sha256: &digest,
        component_bytes: MINIMAL_COMPONENT,
    })?;
    Ok((runner, digest))
}

fn load_crm_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/crm-proposal.wat"))
        .map_err(|_| Error::msg("invalid trusted development WIT component fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.crm",
        installation_id: "inst_crm12345",
        expected_sha256: &digest,
        component_bytes: &bytes,
    })
}

fn load_extension_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/extension-proposal.wat"))
        .map_err(|_| Error::msg("invalid trusted development extension WIT fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.extensions",
        installation_id: "inst_extensions123",
        expected_sha256: &digest,
        component_bytes: &bytes,
    })
}

fn load_brokered_contact_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat"))
        .map_err(|_| Error::msg("invalid trusted WIT host import component"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.brokered-contact",
        installation_id: "inst_brokered123",
        expected_sha256: &digest, component_bytes: &bytes,
    })
}

fn load_multi_service_fixture(runner: &mut RunnerEngine) -> Result<LoadedPlugin> {
    let bytes = wat::parse_str(include_str!("../fixtures/core-multi-service.wat"))
        .map_err(|_| Error::msg("invalid trusted multi-service WIT component fixture"))?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.multi-service",
        installation_id: "inst_multi1234",
        expected_sha256: &digest, component_bytes: &bytes,
    })
}

fn development_opt_in() -> Result<()> {
    if std::env::var("POSTMASTER_V10_DEV_ONLY").as_deref() != Ok("1") {
        return Err(Error::msg("IPC/WIT smoke requires explicit development-only opt-in"));
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--self-test" => {
            let (mut runner, digest) = loaded_runner()?;
            runner.probe_instantiate("inst_smoke123", &digest)?;
            let crm = load_crm_fixture(&mut runner)?;
            assert_eq!(runner.invoke_proposal(
                &crm.installation_id, &crm.artifact_sha256, crm.generation, 2
            )?, 3);
            let extension = load_extension_fixture(&mut runner)?;
            assert_eq!(runner.invoke_extension(
                &extension.installation_id, &extension.artifact_sha256,
                extension.generation, 5, 3,
            )?, 83);
            runner.tick_epoch();
            assert!(runner.unload_exact("inst_smoke123", &digest));
            println!("Postmaster Rust/Wasmtime foundation: typed WIT self-test succeeded");
            Ok(())
        }
        [cmd] if cmd == "--fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            let crm = load_crm_fixture(&mut runner)?;
            // Read-only local fixture metadata for trusted test bootstrap.
            // This is NOT a plugin installation nor a remote attestation API.
            println!("{}", serde_json::json!({
                "plugin_id": crm.plugin_id,
                "installation_id": crm.installation_id,
                "artifact_sha256": crm.artifact_sha256,
                "generation": crm.generation
            }));
            Ok(())
        }
        [cmd] if cmd == "--extension-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            let extension = load_extension_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": extension.plugin_id,
                "installation_id": extension.installation_id,
                "artifact_sha256": extension.artifact_sha256,
                "generation": extension.generation,
                "supported_kinds": ["event", "filter", "guard", "service", "provider", "ui_slot"]
            }));
            Ok(())
        }
        [cmd] if cmd == "--brokered-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            let brokered = load_brokered_contact_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": brokered.plugin_id,
                "installation_id": brokered.installation_id,
                "artifact_sha256": brokered.artifact_sha256,
                "generation": brokered.generation,
                "import": "postmaster:brokered-contact/contact-read@0.1.0#read-engagement",
            }));
            Ok(())
        }
        [cmd] if cmd == "--emit-multi-service-component" => {
            // Developer-controlled fixture byte producer for Ed25519
            // integration tests. Never a plugin signing endpoint.
            development_opt_in()?;
            let component = wat::parse_str(include_str!("../fixtures/core-multi-service.wat"))
                .map_err(|_| Error::msg("invalid fixture component bytes"))?;
            io::stdout().write_all(&component)?;
            Ok(())
        }
        [cmd, socket, uid, connections, plugin_id, installation_id, digest]
            if cmd == "--external-component-ipc-smoke" =>
        {
            // EXPLICIT development-only host entry. A trusted Core caller
            // must verify the Ed25519 publisher signature AND manifest
            // before piping component bytes here; the Runner rechecks SHA,
            // bounded size and Wasmtime Component Model validity. The
            // Runner does not accept a bundle signing key from guest code.
            development_opt_in()?;
            if plugin_id != "com.postmaster.multi-service" {
                return Err(Error::msg("external development WIT plugin unsupported"));
            }
            let allowed_uid: u32 = uid.parse()
                .map_err(|_| Error::msg("invalid expected Core peer UID"))?;
            let count: usize = connections.parse()
                .map_err(|_| Error::msg("invalid development IPC connection budget"))?;
            // No filesystem path crosses the verification-to-load boundary.
            // A bounded pipe transfers only the previously verified bytes.
            let mut input = Vec::new();
            io::stdin()
                .take((MAX_COMPONENT_BYTES + 1) as u64)
                .read_to_end(&mut input)?;
            if input.len() < 8 || input.len() > MAX_COMPONENT_BYTES {
                return Err(Error::msg("invalid external Wasmtime component byte count"));
            }
            let mut runner = RunnerEngine::new(SandboxLimits::default())?;
            let loaded = runner.load(VerifiedWasm {
                plugin_id, installation_id, expected_sha256: digest,
                component_bytes: &input,
            })?;
            if loaded.generation != 1 {
                return Err(Error::msg("unexpected external component generation"));
            }
            // WIT imports/exports must match the pinned development contract
            // BEFORE creating a socket or allowing Core to activate an install.
            runner.validate_multi_service_abi(
                installation_id, digest, loaded.generation,
            )?;
            ipc::serve_smoke_n(Path::new(socket), allowed_uid, count, &runner)?;
            Ok(())
        }
        [cmd] if cmd == "--multi-service-fixture-info" => {
            development_opt_in()?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            load_brokered_contact_fixture(&mut runner)?;
            let multi = load_multi_service_fixture(&mut runner)?;
            println!("{}", serde_json::json!({
                "plugin_id": multi.plugin_id,
                "installation_id": multi.installation_id,
                "artifact_sha256": multi.artifact_sha256,
                "generation": multi.generation,
                "import": "postmaster:core-services/scalar-services@0.1.0#read-scalar",
                "slots": ["contacts.list_full", "contacts.priority_view"],
            }));
            Ok(())
        }
        [cmd, socket, uid, connections] if cmd == "--ipc-smoke" => {
            development_opt_in()?;
            let allowed_uid: u32 = uid.parse().map_err(|_| Error::msg("invalid Core peer UID"))?;
            let count: usize = connections.parse().map_err(|_| Error::msg("invalid smoke connection count"))?;
            let (mut runner, _) = loaded_runner()?;
            load_crm_fixture(&mut runner)?;
            load_extension_fixture(&mut runner)?;
            load_brokered_contact_fixture(&mut runner)?;
            load_multi_service_fixture(&mut runner)?;
            ipc::serve_smoke_n(Path::new(socket), allowed_uid, count, &runner)?;
            println!("Development-only local IPC/WIT smoke completed");
            Ok(())
        }
        _ => Err(Error::msg(
            "Runner is not production-ready; only --self-test or gated --fixture-info / --ipc-smoke are available",
        )),
    }
}

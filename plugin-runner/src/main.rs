//! Test-only entrypoint. A production Runner must only start after Core
//! authentication, WIT capability APIs, persistence and revocation exist.
//! This executable intentionally refuses to launch a network listener.
use wasmtime::{Error, Result};
use postmaster_plugin_runner::{RunnerEngine, SandboxLimits, VerifiedWasm};
use sha2::{Digest, Sha256};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() != Some("--self-test") {
        return Err(Error::msg(
            "Runner is a development proof only; no production IPC server is available",
        ));
    }

    // Canonical empty Component Model binary header; no imported host functions.
    const MINIMAL_COMPONENT: &[u8] = b"\0asm\r\0\x01\0";
    let digest = format!("{:x}", Sha256::digest(MINIMAL_COMPONENT));
    let mut runner = RunnerEngine::new(SandboxLimits::default())?;
    let identity = runner.load(VerifiedWasm {
        plugin_id: "com.postmaster.smoke",
        installation_id: "inst_smoke123",
        expected_sha256: &digest,
        component_bytes: MINIMAL_COMPONENT,
    })?;
    runner.probe_instantiate(&identity.installation_id, &identity.artifact_sha256)?;
    runner.tick_epoch();
    assert!(runner.unload_exact(&identity.installation_id, &identity.artifact_sha256));
    println!("Postmaster Rust/Wasmtime foundation: self-test succeeded (no IPC/network)");
    Ok(())
}

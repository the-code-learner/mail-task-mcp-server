//! Development-only Runner executable. Production startup is refused.
//! The guarded --ipc-smoke mode accepts a bounded number of local Unix
//! connections with kernel peer authentication and a fixed empty component.
//! It provides no plugin tool execution, installer or Core host APIs.
use postmaster_plugin_runner::{RunnerEngine, SandboxLimits, VerifiedWasm, ipc};
use sha2::{Digest, Sha256};
use std::path::Path;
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd] if cmd == "--self-test" => {
            let (mut runner, digest) = loaded_runner()?;
            runner.probe_instantiate("inst_smoke123", &digest)?;
            runner.tick_epoch();
            assert!(runner.unload_exact("inst_smoke123", &digest));
            println!("Postmaster Rust/Wasmtime foundation: self-test succeeded");
            Ok(())
        }
        [cmd, socket, uid, connections] if cmd == "--ipc-smoke" => {
            if std::env::var("POSTMASTER_V10_DEV_ONLY").as_deref() != Ok("1") {
                return Err(Error::msg("IPC smoke requires explicit development-only opt-in"));
            }
            let allowed_uid: u32 = uid.parse().map_err(|_| Error::msg("invalid Core peer UID"))?;
            let count: usize = connections.parse().map_err(|_| Error::msg("invalid smoke connection count"))?;
            let (runner, _) = loaded_runner()?;
            ipc::serve_smoke_n(Path::new(socket), allowed_uid, count, &runner)?;
            println!("Development-only local IPC probe completed");
            Ok(())
        }
        _ => Err(Error::msg(
            "Runner is not production-ready; only --self-test or guarded --ipc-smoke is available",
        )),
    }
}

//! Development-only authenticated Linux Unix-domain IPC for the Runner.
//!
//! The wire protocol exposes ONLY a fixed, read-only Wasmtime instantiate
//! probe for an already loaded component. It does NOT install components,
//! execute plugin tools, broker Core resources, or expose host capabilities.
//! Every connecting peer is checked with kernel SO_PEERCRED before reading
//! any untrusted JSON. Directory/socket permissions are restrictive.
//!
//! This small protocol deliberately makes no production deployment promises.
use crate::RunnerEngine;
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use wasmtime::{Error, Result};

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_REQUEST_BYTES: usize = 16_384;
pub const MAX_RESPONSE_BYTES: usize = 65_536;
pub const MAX_TEST_CONNECTIONS: usize = 16;

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.0) {
            if metadata.file_type().is_socket() {
                let _ = fs::remove_file(&self.0);
            }
        }
    }
}

fn private_listener(path: &Path) -> Result<UnixListener> {
    let dir = path.parent().ok_or_else(|| Error::msg("socket parent required"))?;
    let meta = fs::symlink_metadata(dir)?;
    // Refuse shared parent directories and symlink parents. For production
    // this must additionally be combined with namespace/process separation.
    if !meta.file_type().is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::msg("IPC socket parent must be an owned mode-0700 directory"));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(Error::msg("refuse existing socket path")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(Error::msg("invalid kernel peer credential structure"));
    }
    let credentials = unsafe { credentials.assume_init() };
    Ok(credentials.uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_stream: &UnixStream) -> Result<u32> {
    Err(Error::msg("Linux SO_PEERCRED required"))
}

fn reject(code: &str) -> Value {
    json!({"ok":false, "error":code})
}

/// Strict, bounded Core-request handler. Caller UID is authenticated outside
/// this function, and this function never loads or changes plugin state.
fn handle(request: &Value, runner: &RunnerEngine) -> Value {
    let Some(o) = request.as_object() else {
        return reject("invalid_request");
    };
    if o.len() != 6
        || o.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
        || o.get("op").and_then(Value::as_str) != Some("probe")
    {
        return reject("invalid_request");
    }
    let (
        Some(plugin_id),
        Some(installation_id),
        Some(artifact_sha256),
        Some(generation),
    ) = (
        o.get("plugin_id").and_then(Value::as_str),
        o.get("installation_id").and_then(Value::as_str),
        o.get("artifact_sha256").and_then(Value::as_str),
        o.get("generation").and_then(Value::as_u64),
    ) else {
        return reject("invalid_request");
    };
    if o.keys().any(|key| !matches!(
        key.as_str(),
        "v" | "op" | "plugin_id" | "installation_id" | "artifact_sha256" | "generation"
    )) {
        return reject("invalid_request");
    }
    // Never use guest/request-supplied identity as authority. Only the
    // pinned host-installer identity already stored in the Runner counts.
    let Some(installed) = runner.lookup(installation_id) else {
        return reject("stale_or_unavailable");
    };
    if installed.plugin_id != plugin_id
        || installed.artifact_sha256 != artifact_sha256
        || installed.generation != generation
    {
        return reject("stale_or_unavailable");
    }
    if runner.probe_instantiate(installation_id, artifact_sha256).is_err() {
        return reject("component_failed");
    }
    json!({
        "ok":true,
        "generation": installed.generation,
        "engine_revision":runner.revision(),
        "capabilities":"none"
    })
}

fn reply(stream: &mut UnixStream, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(Error::msg("IPC response too large"));
    }
    stream.write_all(&bytes)?;
    Ok(())
}

fn serve_connection(mut stream: UnixStream, runner: &RunnerEngine, allowed_uid: u32) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    if peer_uid(&stream)? != allowed_uid {
        // Peer is rejected before receiving or parsing application data.
        reply(&mut stream, &reject("unauthorized_peer"))?;
        return Ok(());
    }
    let mut reader = BufReader::new(stream.try_clone()?).take((MAX_REQUEST_BYTES + 1) as u64);
    let mut bytes = Vec::new();
    if reader.read_until(b'\n', &mut bytes).is_err()
        || bytes.len() > MAX_REQUEST_BYTES
        || bytes.last() != Some(&b'\n')
    {
        reply(&mut stream, &reject("invalid_request"))?;
        return Ok(());
    }
    let answer = match serde_json::from_slice::<Value>(&bytes) {
        Ok(request) => handle(&request, runner),
        Err(_) => reject("invalid_request"),
    };
    reply(&mut stream, &answer)
}

/// Explicit test-only startup. The caller must pass a bounded connection
/// count. There is intentionally no normal production serve/daemon mode.
pub fn serve_smoke_n(
    path: &Path,
    allowed_uid: u32,
    connections: usize,
    runner: &RunnerEngine,
) -> Result<()> {
    if connections == 0 || connections > MAX_TEST_CONNECTIONS {
        return Err(Error::msg("invalid bounded smoke connection count"));
    }
    if allowed_uid == 0 {
        return Err(Error::msg("IPC smoke refuses root as caller"));
    }
    let listener = private_listener(path)?;
    let _cleanup = SocketCleanup(path.to_owned());
    for _ in 0..connections {
        let (stream, _) = listener.accept()?;
        serve_connection(stream, runner, allowed_uid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SandboxLimits, VerifiedWasm};
    use sha2::{Digest, Sha256};

    #[test]
    fn exact_generation_required_and_no_mutating_rpc() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = b"\0asm\r\0\x01\0";
        let digest = format!("{:x}", Sha256::digest(data));
        runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.smoke",
            installation_id: "inst_smoke123",
            expected_sha256: &digest,
            component_bytes: data,
        }).unwrap();
        let request = json!({
            "v":1, "op":"probe", "plugin_id":"com.postmaster.smoke",
            "installation_id":"inst_smoke123", "artifact_sha256":digest,
            "generation":1
        });
        assert_eq!(handle(&request, &runner)["ok"], true);
        let mut stale = request.clone();
        stale["generation"] = json!(2);
        assert_eq!(handle(&stale, &runner)["error"], "stale_or_unavailable");
        let mut unsafe_rpc = request.clone();
        unsafe_rpc["op"] = json!("install");
        assert_eq!(handle(&unsafe_rpc, &runner)["error"], "invalid_request");
        let mut additional = request.clone();
        additional["grant"] = json!("all");
        assert_eq!(handle(&additional, &runner)["error"], "invalid_request");
    }
}

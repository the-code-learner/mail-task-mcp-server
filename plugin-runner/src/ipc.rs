//! Development-only authenticated Linux Unix-domain IPC for the Runner.
//!
//! The wire protocol exposes a fixed instantiate probe and a fixed typed WIT
//! CRM proposal export for already loaded test fixtures. It does NOT install
//! arbitrary components, broker Core resources, or expose host capabilities.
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
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wasmtime::{Error, Result};

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_REQUEST_BYTES: usize = 16_384;
pub const MAX_RESPONSE_BYTES: usize = 65_536;
pub const MAX_TEST_CONNECTIONS: usize = 16;

pub(crate) struct SocketCleanup(pub(crate) PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.0) {
            if metadata.file_type().is_socket() {
                let _ = fs::remove_file(&self.0);
            }
        }
    }
}

pub(crate) fn private_listener(path: &Path) -> Result<UnixListener> {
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
pub(crate) fn peer_credentials(stream: &UnixStream) -> Result<(libc::pid_t, u32)> {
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
    Ok((credentials.pid, credentials.uid))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn peer_credentials(_stream: &UnixStream) -> Result<(libc::pid_t, u32)> {
    Err(Error::msg("Linux SO_PEERCRED required"))
}

/// Pin the process that originally spawned this Runner. This is a private
/// single-Core process IPC protocol, not a multi-worker shared-user socket.
pub(crate) fn trusted_core_parent_pid() -> Result<libc::pid_t> {
    #[cfg(target_os = "linux")]
    {
        let pid = unsafe { libc::getppid() };
        if pid <= 1 {
            return Err(Error::msg("signed Runner has no trusted Core parent PID"));
        }
        Ok(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::msg("signed Core PID binding requires Linux"))
    }
}

/// SO_PEERCRED PID and UID MUST match the original Core parent, while the
/// Runner is still the actual child of that pinned PID. This prevents a
/// sibling process using the same numeric UID from invoking Core WIT IPC.
pub(crate) fn authenticated_core_peer(
    stream: &UnixStream, allowed_uid: u32,
    pinned_parent_pid: libc::pid_t,
) -> Result<bool> {
    let (peer_pid, peer_uid) = peer_credentials(stream)?;
    Ok(peer_uid == allowed_uid
       && peer_pid == pinned_parent_pid
       && pinned_parent_pid > 1
       && unsafe {libc::getppid()} == pinned_parent_pid)
}

pub(crate) fn reject(code: &str) -> Value {
    json!({"ok":false, "error":code})
}

fn surface_kind_id(value: &str) -> Option<u32> {
    match value {
        "event" => Some(0),
        "filter" => Some(1),
        "guard" => Some(2),
        "service" => Some(3),
        "provider" => Some(4),
        "ui_slot" => Some(5),
        _ => None,
    }
}

/// Strict, bounded Core-request handler. Caller UID+PID is authenticated outside
/// this function, and this function never loads or changes plugin state.
pub(crate) fn handle(request: &Value, runner: &RunnerEngine) -> Value {
    let Some(o) = request.as_object() else {
        return reject("invalid_request");
    };
    let operation = o.get("op").and_then(Value::as_str);
    if operation==Some("native_event_v1") {
        return handle_native_event_v1(o,runner);
    }
    let is_probe = operation == Some("probe");
    let is_loaded = operation == Some("signed_wasm_loaded");
    let is_proposal = operation == Some("propose");
    let is_extension = operation == Some("extension");
    if (!is_probe && !is_loaded && !is_proposal && !is_extension)
        || o.len() != (if is_extension { 8 } else if is_proposal { 7 } else { 6 })
        || o.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
        || o.keys().any(|key| !matches!(
            key.as_str(),
            "v" | "op" | "plugin_id" | "installation_id"
            | "artifact_sha256" | "generation" | "engagement_level"
            | "surface_kind" | "input_value"
        ))
        || ((is_probe || is_loaded) && (o.contains_key("engagement_level")
            || o.contains_key("surface_kind") || o.contains_key("input_value")))
        || (is_proposal && (o.contains_key("surface_kind") || o.contains_key("input_value")))
        || (is_extension && o.contains_key("engagement_level"))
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
    // These are selectors, NEVER an authority source. The installed
    // identity came exclusively from the trusted runner/installer.
    let Some(installed) = runner.lookup(installation_id) else {
        return reject("stale_or_unavailable");
    };
    if installed.plugin_id != plugin_id
        || installed.artifact_sha256 != artifact_sha256
        || installed.generation != generation
    {
        return reject("stale_or_unavailable");
    }
    if is_extension {
        let (Some(kind), Some(value)) = (
            o.get("surface_kind").and_then(Value::as_str)
                .and_then(surface_kind_id),
            o.get("input_value").and_then(Value::as_u64),
        ) else {
            return reject("invalid_request");
        };
        if value > 7 {
            return reject("invalid_request");
        }
        // Real import-free WIT guest returns ONLY an untrusted bounded scalar.
        return match runner.invoke_extension(
            installation_id, artifact_sha256, generation, kind, value as u32,
        ) {
            Ok(candidate) => json!({
                "ok": true,
                "generation": installed.generation,
                "extension_value": candidate,
                "capabilities": "none"
            }),
            Err(_) => reject("component_failed"),
        };
    }
    if is_proposal {
        let Some(level) = o.get("engagement_level").and_then(Value::as_u64) else {
            return reject("invalid_request");
        };
        if level > 5 {
            return reject("invalid_request");
        }
        // Only a pure, typed WIT proposal; NEVER commit Core changes here.
        return match runner.invoke_proposal(
            installation_id, artifact_sha256, generation, level as u32
        ) {
            Ok(candidate) => json!({
                "ok": true,
                "generation": installed.generation,
                "proposed_priority": candidate,
                "capabilities": "none"
            }),
            Err(_) => reject("component_failed"),
        };
    }
    // A component with WIT imports cannot be instantiated through the
    // legacy EMPTY probe linker. The signed-bundle loader needs only a
    // read-only exact SHA/generation receipt for already compiled bytes.
    // This metadata endpoint never claims to verify signatures (Core does).
    if !is_loaded
        && runner.probe_instantiate(installation_id, artifact_sha256).is_err()
    {
        return reject("component_failed");
    }
    json!({
        "ok":true,
        "generation": installed.generation,
        "engine_revision":runner.revision(),
        "capabilities":"none"
    })
}

/// Fixed reviewed native event ABI, separate from legacy scalar callbacks.
fn handle_native_event_v1(o:&serde_json::Map<String,Value>,runner:&RunnerEngine)->Value {
    use sha2::{Digest,Sha256};
    let schema=format!("{:x}",Sha256::digest(b"postmaster:native-events/opaque-event@1.0.0|kind:u32(1=knowledge.create,2=knowledge.update,3=knowledge.delete,4=scheduler.reminder.created)|event-id:u128|resource-handle:u128|source-context-sha256:u256|result:u64"));
    if o.len()!=8 || o.get("v").and_then(Value::as_u64)!=Some(PROTOCOL_VERSION)
        || o.get("schema_sha256").and_then(Value::as_str)!=Some(schema.as_str())
        || o.keys().any(|key|!matches!(key.as_str(),"v"|"op"|"plugin_id"|"installation_id"
            |"artifact_sha256"|"generation"|"schema_sha256"|"event_words"))
    {return reject("invalid_request");}
    let (Some(plugin),Some(installation),Some(digest),Some(generation),Some(fields))=(
        o.get("plugin_id").and_then(Value::as_str),
        o.get("installation_id").and_then(Value::as_str),
        o.get("artifact_sha256").and_then(Value::as_str),
        o.get("generation").and_then(Value::as_u64),
        o.get("event_words").and_then(Value::as_array),
    ) else {return reject("invalid_request");};
    if plugin!="com.postmaster.extensions" || fields.len()!=9 {
        return reject("invalid_request");
    }
    let Some(kind)=fields[0].as_u64() else {return reject("invalid_request");};
    if !(1..=4).contains(&kind) {return reject("invalid_request");}
    let mut words=[0_u64;8];
    for (slot,field) in words.iter_mut().zip(fields.iter().skip(1)) {
        let Some(value)=field.as_u64() else {return reject("invalid_request");};
        *slot=value;
    }
    let Some(installed)=runner.lookup(installation) else {return reject("stale_or_unavailable");};
    if installed.plugin_id!=plugin || installed.artifact_sha256!=digest || installed.generation!=generation {
        return reject("stale_or_unavailable");
    }
    match runner.invoke_native_event_v1(installation,digest,generation,kind as u32,words) {
        Ok(value)=>json!({"ok":true,"generation":generation,"native_event_result":value,
                         "schema_sha256":schema,"capabilities":"none"}),
        Err(_)=>reject("component_failed"),
    }
}

/// Bounded, synchronous callback over the *same* authenticated Core IPC
/// connection. This is a fixed host import, NOT arbitrary guest RPC.
fn brokered_contact_import(
    request: &Value, runner: &RunnerEngine, stream: &mut UnixStream,
) -> Value {
    let Some(o) = request.as_object() else {
        return reject("invalid_request");
    };
    let bound = o.get("op").and_then(Value::as_str) == Some("brokered_contact_bound");
    let invocation = if bound {
        match o.get("invocation_id").and_then(Value::as_str) {
            Some(id) if id.len() == 32
                && id.bytes().all(|byte|
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                ) => Some(id.to_owned()),
            _ => return reject("invalid_request"),
        }
    } else {
        None
    };
    if (o.len() != if bound { 7 } else { 6 })
        || (!bound && o.get("op").and_then(Value::as_str) != Some("brokered_contact"))
        || o.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
        || o.keys().any(|key| !matches!(
            key.as_str(), "v" | "op" | "plugin_id"
            | "installation_id" | "artifact_sha256" | "generation"
            | "invocation_id"
        ))
    {
        return reject("invalid_request");
    }
    let (Some(plugin_id), Some(installation_id), Some(digest), Some(generation)) = (
        o.get("plugin_id").and_then(Value::as_str),
        o.get("installation_id").and_then(Value::as_str),
        o.get("artifact_sha256").and_then(Value::as_str),
        o.get("generation").and_then(Value::as_u64),
    ) else {
        return reject("invalid_request");
    };
    if plugin_id != "com.postmaster.brokered-contact" {
        return reject("invalid_request");
    }
    let Some(installed) = runner.lookup(installation_id) else {
        return reject("stale_or_unavailable");
    };
    if installed.plugin_id != plugin_id
        || installed.artifact_sha256 != digest
        || installed.generation != generation
    {
        return reject("stale_or_unavailable");
    }
    let bridge = match stream.try_clone() {
        Ok(copy) => Arc::new(Mutex::new(copy)),
        Err(_) => return reject("component_failed"),
    };
    let correlated = invocation.clone();
    let request_core = move || -> Result<u32> {
        let mut channel = bridge.lock()
            .map_err(|_| Error::msg("Core import IPC lock unavailable"))?;
        let mut frame = json!({
            "v": PROTOCOL_VERSION,
            "type": "host_import",
            "service": "contacts",
            "operation": "read_engagement",
        });
        if let Some(ref id) = correlated {
            frame["invocation_id"] = json!(id);
        }
        reply(&mut channel, &frame)?;
        // Never trust a host-returned scalar without exact schema and bounds.
        // The socket has a bounded timeout; no sensitive data is logged.
        let mut reader = BufReader::new(channel.try_clone()?)
            .take((MAX_REQUEST_BYTES + 1) as u64);
        let mut frame = Vec::new();
        if reader.read_until(b'\n', &mut frame).is_err()
            || frame.len() > MAX_REQUEST_BYTES
            || frame.last() != Some(&b'\n')
        {
            return Err(Error::msg("invalid Core host import reply"));
        }
        let value: Value = serde_json::from_slice(&frame)?;
        let result = value.as_object()
            .ok_or_else(|| Error::msg("invalid Core host import object"))?;
        if result.len() != 4
            || result.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
            || result.get("type").and_then(Value::as_str) != Some("host_result")
            || result.get("ok").and_then(Value::as_bool) != Some(true)
        {
            return Err(Error::msg("Core denied WIT host import"));
        }
        let scalar = result.get("value").and_then(Value::as_u64)
            .ok_or_else(|| Error::msg("invalid Core scalar type"))?;
        if scalar > 5 {
            return Err(Error::msg("Core contact scalar outside bounds"));
        }
        Ok(scalar as u32)
    };
    match runner.invoke_brokered_contact(
        installation_id, digest, generation, request_core,
    ) {
        Ok(candidate) => {
            let mut answer = json!({
                "ok": true, "generation": installed.generation,
                "proposed_scalar": candidate,
                "capabilities": "contacts.read_engagement-only",
            });
            if let Some(ref id) = invocation {
                answer["invocation_id"] = json!(id);
            }
            answer
        },
        Err(_) => reject("component_failed"),
    }
}

/// Development-only two-service WIT guest; Rust forwards only numeric
/// selectors. Core chooses the actual resource and independent permissions.
fn multi_service_import(
    request: &Value, runner: &RunnerEngine, stream: &mut UnixStream,
) -> Value {
    let Some(o) = request.as_object() else {
        return reject("invalid_request");
    };
    // Versioned ABI metadata is a Core-issued contract correlation check,
    // NOT a permission or a guest-supplied capability declaration.
    let versioned = o.get("op").and_then(Value::as_str)
        == Some("multi_service_versioned");
    if o.len() != (if versioned { 9 } else { 7 })
        || (!versioned
            && o.get("op").and_then(Value::as_str) != Some("multi_service"))
        || o.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
        || o.keys().any(|key| !matches!(
            key.as_str(), "v" | "op" | "plugin_id"
            | "installation_id" | "artifact_sha256" | "generation"
            | "invocation_id" | "abi" | "manifest_sha256"
        ))
    {
        return reject("invalid_request");
    }
    let contract_digest = if versioned {
        if o.get("abi").and_then(Value::as_str)
            != Some("postmaster:core-services/scalar-services@0.1.0")
        {
            return reject("invalid_request");
        }
        match o.get("manifest_sha256").and_then(Value::as_str) {
            Some(digest) if digest.len() == 64
                && digest.bytes().all(|c|
                    c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                ) => Some(digest.to_owned()),
            _ => return reject("invalid_request"),
        }
    } else {
        None
    };
    let (Some(plugin_id), Some(installation_id), Some(digest), Some(generation), Some(id)) = (
        o.get("plugin_id").and_then(Value::as_str),
        o.get("installation_id").and_then(Value::as_str),
        o.get("artifact_sha256").and_then(Value::as_str),
        o.get("generation").and_then(Value::as_u64),
        o.get("invocation_id").and_then(Value::as_str),
    ) else {
        return reject("invalid_request");
    };
    if plugin_id != "com.postmaster.multi-service"
        || id.len() != 32
        || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return reject("invalid_request");
    }
    let Some(installed) = runner.lookup(installation_id) else {
        return reject("stale_or_unavailable");
    };
    if installed.plugin_id != plugin_id
        || installed.artifact_sha256 != digest
        || installed.generation != generation
    {
        return reject("stale_or_unavailable");
    }
    let bridge = match stream.try_clone() {
        Ok(copy) => Arc::new(Mutex::new(copy)),
        Err(_) => return reject("component_failed"),
    };
    let invocation = id.to_owned();
    let callback_id = invocation.clone();
    let callback_digest = contract_digest.clone();
    let read = move |slot: u32| -> Result<u32> {
        if slot > 1 {
            return Err(Error::msg("unrecognized WIT Core service slot"));
        }
        let mut channel = bridge.lock()
            .map_err(|_| Error::msg("multi-service IPC unavailable"))?;
        let mut frame = json!({
            "v": PROTOCOL_VERSION, "type":"host_import",
            "invocation_id": callback_id, "slot": slot,
        });
        if let Some(ref digest) = callback_digest {
            frame["abi"] = json!("postmaster:core-services/scalar-services@0.1.0");
            frame["manifest_sha256"] = json!(digest);
        }
        reply(&mut channel, &frame)?;
        let mut reader = BufReader::new(channel.try_clone()?)
            .take((MAX_REQUEST_BYTES + 1) as u64);
        let mut frame = Vec::new();
        if reader.read_until(b'\n', &mut frame).is_err()
            || frame.len() > MAX_REQUEST_BYTES
            || frame.last() != Some(&b'\n')
        {
            return Err(Error::msg("Core multi-service reply unavailable"));
        }
        let result: Value = serde_json::from_slice(&frame)?;
        let Some(o) = result.as_object() else {
            return Err(Error::msg("invalid Core multi-service envelope"));
        };
        if o.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION)
            || o.get("type").and_then(Value::as_str) != Some("host_result")
            || o.get("invocation_id").and_then(Value::as_str) != Some(callback_id.as_str())
            || o.get("slot").and_then(Value::as_u64) != Some(slot.into())
        {
            return Err(Error::msg("mismatched Core multi-service request correlation"));
        }
        if let Some(ref digest) = callback_digest {
            if o.get("abi").and_then(Value::as_str)
                != Some("postmaster:core-services/scalar-services@0.1.0")
                || o.get("manifest_sha256").and_then(Value::as_str)
                    != Some(digest.as_str())
            {
                return Err(Error::msg("Core WIT manifest digest/version mismatch"));
            }
        }
        if o.get("ok").and_then(Value::as_bool) != Some(true)
            || o.len() != (if callback_digest.is_some() { 8 } else { 6 })
        {
            return Err(Error::msg("Core service import denied"));
        }
        let value = o.get("value").and_then(Value::as_u64)
            .ok_or_else(|| Error::msg("invalid typed Core service response"))?;
        let max = if slot == 0 { 5 } else { 3 };
        if value > max {
            return Err(Error::msg("out-of-range Core service response"));
        }
        Ok(value as u32)
    };
    match runner.invoke_multi_service(
        installation_id, digest, generation, read,
    ) {
        Ok(candidate) => {
            let mut answer = json!({
                "ok": true, "generation": installed.generation,
                "invocation_id": invocation, "proposed_scalar": candidate,
                "capabilities":"core-selected-services-only",
            });
            if let Some(ref digest) = contract_digest {
                answer["abi"] = json!("postmaster:core-services/scalar-services@0.1.0");
                answer["manifest_sha256"] = json!(digest);
            }
            answer
        },
        Err(_) => reject("component_failed"),
    }
}

pub(crate) fn reply(stream: &mut UnixStream, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(Error::msg("IPC response too large"));
    }
    stream.write_all(&bytes)?;
    Ok(())
}

fn serve_connection(
    mut stream: UnixStream, runner: &RunnerEngine, allowed_uid: u32,
    pinned_parent_pid: libc::pid_t,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    if !authenticated_core_peer(&stream, allowed_uid, pinned_parent_pid)? {
        // Same-UID non-Core processes are rejected BEFORE application data.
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
        Ok(request) if matches!(
            request.get("op").and_then(Value::as_str),
            Some("multi_service" | "multi_service_versioned")
        ) => multi_service_import(&request, runner, &mut stream),
        Ok(request) if matches!(
            request.get("op").and_then(Value::as_str),
            Some("brokered_contact" | "brokered_contact_bound")
        ) => brokered_contact_import(&request, runner, &mut stream),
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
    let parent_pid = trusted_core_parent_pid()?;
    let listener = private_listener(path)?;
    let _cleanup = SocketCleanup(path.to_owned());
    for _ in 0..connections {
        let (stream, _) = listener.accept()?;
        serve_connection(stream, runner, allowed_uid, parent_pid)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SandboxLimits, VerifiedWasm};

    #[cfg(target_os = "linux")]
    #[test]
    fn unix_peer_credentials_are_kernel_pid_and_uid_not_just_uid() {
        let (client, _server) = UnixStream::pair().unwrap();
        let (pid, uid) = peer_credentials(&client).unwrap();
        assert_eq!(pid, std::process::id() as libc::pid_t);
        assert_eq!(uid, unsafe {libc::getuid()});
        // A socket connected from this Rust process must never impersonate
        // the distinct parent process that started this test executable.
        assert!(!authenticated_core_peer(&client, uid, trusted_core_parent_pid().unwrap()).unwrap());
    }
    use sha2::{Digest, Sha256};

    #[test]
    fn typed_native_event_real_fixture_consumes_all_words_and_refuses_wrong_contract() {
        let mut runner=RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes=wat::parse_str(include_str!("../fixtures/extension-proposal.wat")).unwrap();
        let digest=format!("{:x}",Sha256::digest(&bytes));
        let id=runner.load(VerifiedWasm{plugin_id:"com.postmaster.extensions",
            installation_id:"inst_extensions123",expected_sha256:&digest,component_bytes:&bytes}).unwrap();
        let schema=format!("{:x}",Sha256::digest(b"postmaster:native-events/opaque-event@1.0.0|kind:u32(1=knowledge.create,2=knowledge.update,3=knowledge.delete,4=scheduler.reminder.created)|event-id:u128|resource-handle:u128|source-context-sha256:u256|result:u64"));
        let fields=[4_u64,1,2,3,4,5,6,7,u64::MAX];
        let expected=fields[1..].iter().fold(fields[0],|a,b|(a ^ *b).wrapping_mul(1099511628211));
        let base=json!({"v":1,"op":"native_event_v1","plugin_id":id.plugin_id,
            "installation_id":id.installation_id,"artifact_sha256":digest,"generation":id.generation,
            "schema_sha256":schema,"event_words":fields});
        let answer=handle(&base,&runner);
        assert_eq!(answer["native_event_result"],json!(expected));
        assert_eq!(answer["capabilities"],"none");
        for (field,wrong) in [
            ("schema_sha256",json!("unreviewed")),
            ("event_words",json!([5,1,2,3,4,5,6,7,8])),
            ("event_words",json!([4,1,2,3,4,5,6,7,true])),
            ("event_words",json!([4,1,2,3,4,5,6,7])),
            ("generation",json!(999)),
        ] {
            let mut bad=base.clone();bad[field]=wrong;
            assert_eq!(handle(&bad,&runner)["ok"],false);
        }
    }

    #[test]
    fn typed_wit_ipc_is_pure_and_strictly_bounded() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/crm-proposal.wat")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&data));
        let identity = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.crm", installation_id: "inst_crm12345",
            expected_sha256: &digest, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v":1, "op":"propose", "plugin_id":identity.plugin_id,
            "installation_id":identity.installation_id,
            "artifact_sha256":digest, "generation":identity.generation,
            "engagement_level":2
        });
        assert_eq!(handle(&base, &runner)["proposed_priority"], 3);
        assert_eq!(handle(&base, &runner)["capabilities"], "none");
        let mut bad_arg = base.clone();
        bad_arg["engagement_level"] = json!(6);
        assert_eq!(handle(&bad_arg, &runner)["error"], "invalid_request");
        let mut obsolete = base.clone();
        obsolete["generation"] = json!(999);
        assert_eq!(handle(&obsolete, &runner)["error"], "stale_or_unavailable");
        let mut forbidden = base.clone();
        forbidden["effect"] = json!("write");
        assert_eq!(handle(&forbidden, &runner)["error"], "invalid_request");
        let mut role = base.clone();
        role["op"] = json!("send");
        assert_eq!(handle(&role, &runner)["error"], "invalid_request");
        // Guest may return 99; Rust forwards it as untrusted proposal only.
        let mut wrong_candidate = base.clone();
        wrong_candidate["engagement_level"] = json!(5);
        assert_eq!(handle(&wrong_candidate, &runner)["proposed_priority"], 99);
    }

    #[test]
    fn extension_ipc_accepts_only_fixed_kinds_and_bounded_scalar() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/extension-proposal.wat")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&data));
        let identity = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.extensions",
            installation_id: "inst_extensions123",
            expected_sha256: &digest, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v":1, "op":"extension",
            "plugin_id":identity.plugin_id, "installation_id":identity.installation_id,
            "artifact_sha256":digest, "generation":identity.generation,
            "surface_kind":"guard", "input_value":3,
        });
        assert_eq!(handle(&base, &runner)["extension_value"], 35);
        assert_eq!(handle(&base, &runner)["capabilities"], "none");
        for bad in [
            ("surface_kind", json!("unknown")),
            ("surface_kind", json!(5)),
            ("input_value", json!(8)),
            ("input_value", json!(-1)),
            ("input_value", json!(true)),
            ("input_value", json!("3")),
        ] {
            let mut mutated = base.clone();
            mutated[bad.0] = bad.1;
            assert_eq!(handle(&mutated, &runner)["error"], "invalid_request");
        }
        let mut stale = base.clone();
        stale["generation"] = json!(identity.generation + 1);
        assert_eq!(handle(&stale, &runner)["error"], "stale_or_unavailable");
        let mut unrelated = base.clone();
        unrelated["tenant_id"] = json!("tenant-a");
        assert_eq!(handle(&unrelated, &runner)["error"], "invalid_request");
        let mut injected = base.clone();
        injected["core_grant"] = json!("admin");
        assert_eq!(handle(&injected, &runner)["error"], "invalid_request");
        let mut wrong_op = base.clone();
        wrong_op["op"] = json!("run_guest_as_admin");
        assert_eq!(handle(&wrong_op, &runner)["error"], "invalid_request");
        let mut mixed = base.clone();
        mixed["engagement_level"] = json!(2);
        assert_eq!(handle(&mixed, &runner)["error"], "invalid_request");
        // Host-visible success does not confer any mutation authority.
        for kind in ["event", "filter", "guard", "service", "provider", "ui_slot"] {
            let mut req = base.clone();
            req["surface_kind"] = json!(kind);
            assert!(handle(&req, &runner)["extension_value"].as_u64().unwrap() <= 87);
        }
    }

    #[test]
    fn brokered_contact_import_requires_exact_protocol_without_guest_authority() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat")).unwrap();
        let sha = format!("{:x}", Sha256::digest(&data));
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.brokered-contact",
            installation_id: "inst_brokered123",
            expected_sha256: &sha, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v":1, "op":"brokered_contact", "plugin_id":id.plugin_id,
            "installation_id":id.installation_id,
            "artifact_sha256":sha, "generation":id.generation,
        });
        let (mut client, _peer) = UnixStream::pair().unwrap();
        let mut invalid = base.clone();
        invalid["tenant_id"] = json!("tenant-a");
        assert_eq!(brokered_contact_import(&invalid, &runner, &mut client)["error"], "invalid_request");
        let mut injected = base.clone();
        injected["contact_id"] = json!("contact_other");
        assert_eq!(brokered_contact_import(&injected, &runner, &mut client)["error"], "invalid_request");
        let mut grant = base.clone();
        grant["grant_id"] = json!(9999);
        assert_eq!(brokered_contact_import(&grant, &runner, &mut client)["error"], "invalid_request");
        let mut stale = base.clone();
        stale["generation"] = json!(id.generation+1);
        assert_eq!(brokered_contact_import(&stale, &runner, &mut client)["error"], "stale_or_unavailable");
        let mut wrong = base.clone();
        wrong["op"] = json!("delete");
        assert_eq!(handle(&wrong, &runner)["error"], "invalid_request");
        assert_eq!(handle(&base, &runner)["error"], "invalid_request");
    }

    #[test]
    fn bound_invocation_id_is_strict_and_never_grants_broad_access() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat")).unwrap();
        let sha = format!("{:x}", Sha256::digest(&data));
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.brokered-contact",
            installation_id: "inst_brokered123",
            expected_sha256: &sha, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v": 1, "op":"brokered_contact_bound",
            "plugin_id":id.plugin_id, "installation_id":id.installation_id,
            "artifact_sha256":sha, "generation":id.generation,
            "invocation_id":"a".repeat(32),
        });
        let (mut client, _peer) = UnixStream::pair().unwrap();
        for field in [
            ("invocation_id", json!("A".repeat(32))),
            ("invocation_id", json!("b".repeat(31))),
            ("invocation_id", json!("../../unauthorized")),
            ("invocation_id", json!(null)),
        ] {
            let mut invalid = base.clone();
            invalid[field.0] = field.1;
            assert_eq!(brokered_contact_import(&invalid, &runner, &mut client)["error"], "invalid_request");
        }
        let mut forged = base.clone();
        forged["tenant_id"] = json!("foreign");
        assert_eq!(brokered_contact_import(&forged, &runner, &mut client)["error"], "invalid_request");
        let mut forged_grant = base.clone();
        forged_grant["grant_id"] = json!(123);
        assert_eq!(brokered_contact_import(&forged_grant, &runner, &mut client)["error"], "invalid_request");
        let mut forged_resource = base.clone();
        forged_resource["contact_id"] = json!("contact_other");
        assert_eq!(brokered_contact_import(&forged_resource, &runner, &mut client)["error"], "invalid_request");
        let mut stale = base.clone();
        stale["generation"] = json!(id.generation+1);
        assert_eq!(brokered_contact_import(&stale, &runner, &mut client)["error"], "stale_or_unavailable");
        let mut unrelated = base.clone();
        unrelated["op"] = json!("brokered_contact");
        assert_eq!(brokered_contact_import(&unrelated, &runner, &mut client)["error"], "invalid_request");
        assert_eq!(handle(&base, &runner)["error"], "invalid_request");
    }

    #[test]
    fn multi_service_rpc_is_strictly_correlated_and_never_takes_guest_resource_ids() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/core-multi-service.wat")).unwrap();
        let sha = format!("{:x}", Sha256::digest(&data));
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_multi1234",
            expected_sha256: &sha, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v":1, "op":"multi_service", "plugin_id":id.plugin_id,
            "installation_id":id.installation_id,
            "artifact_sha256":sha, "generation":id.generation,
            "invocation_id":"a".repeat(32),
        });
        let (mut client, _peer) = UnixStream::pair().unwrap();
        for (field, value) in [
            ("invocation_id", json!("A".repeat(32))),
            ("invocation_id", json!("x".repeat(32))),
            ("invocation_id", json!(false)),
            ("generation", json!(null)),
        ] {
            let mut corrupted = base.clone();
            corrupted[field] = value;
            assert_eq!(multi_service_import(&corrupted, &runner, &mut client)["error"], "invalid_request");
        }
        for extra in ["tenant_id", "contact_id", "capability", "grant_id", "account_id", "slot"] {
            let mut injected = base.clone();
            injected[extra] = json!("elevated");
            assert_eq!(multi_service_import(&injected, &runner, &mut client)["error"], "invalid_request");
        }
        let mut stale = base.clone();
        stale["generation"] = json!(id.generation+1);
        assert_eq!(multi_service_import(&stale, &runner, &mut client)["error"], "stale_or_unavailable");
        assert_eq!(handle(&base, &runner)["error"], "invalid_request");
    }

    #[test]
    fn versioned_wit_manifest_identity_and_abi_are_strict_wire_contracts() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/core-multi-service.wat")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&data));
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_multi1234",
            expected_sha256: &digest, component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v": 1, "op":"multi_service_versioned",
            "plugin_id":id.plugin_id, "installation_id":id.installation_id,
            "artifact_sha256":digest, "generation":id.generation,
            "invocation_id":"a".repeat(32),
            "abi":"postmaster:core-services/scalar-services@0.1.0",
            "manifest_sha256":"b".repeat(64),
        });
        let (mut client, _peer) = UnixStream::pair().unwrap();
        for (field, value) in [
            ("abi", json!("postmaster:core-services/scalar-services@0.2.0")),
            ("abi", json!(null)),
            ("manifest_sha256", json!("A".repeat(64))),
            ("manifest_sha256", json!("b".repeat(63))),
            ("manifest_sha256", json!(false)),
        ] {
            let mut invalid = base.clone();
            invalid[field] = value;
            assert_eq!(multi_service_import(&invalid, &runner, &mut client)["error"], "invalid_request");
        }
        for extra in ["tenant_id", "capability", "resource", "grant", "slot", "session_id"] {
            let mut injected = base.clone();
            injected[extra] = json!("cannot-escalate");
            assert_eq!(multi_service_import(&injected, &runner, &mut client)["error"], "invalid_request");
        }
        let mut old = base.clone();
        old["op"] = json!("multi_service");
        assert_eq!(multi_service_import(&old, &runner, &mut client)["error"], "invalid_request");
        let mut stale = base.clone();
        stale["generation"] = json!(id.generation + 1);
        assert_eq!(multi_service_import(&stale, &runner, &mut client)["error"], "stale_or_unavailable");
        assert_eq!(handle(&base, &runner)["error"], "invalid_request");
    }

    #[test]
    fn read_only_signed_loader_status_rejects_stale_identity_and_extra_metadata() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let data = wat::parse_str(include_str!("../fixtures/core-multi-service.wat")).unwrap();
        let sha = format!("{:x}", Sha256::digest(&data));
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_external123",
            expected_sha256: &sha,
            component_bytes: &data,
        }).unwrap();
        let base = json!({
            "v":1, "op":"signed_wasm_loaded",
            "plugin_id":id.plugin_id, "installation_id":id.installation_id,
            "artifact_sha256":sha, "generation":id.generation,
        });
        let receipt = handle(&base, &runner);
        assert_eq!(receipt["ok"], true);
        assert_eq!(receipt["generation"], 1);
        assert_eq!(receipt["capabilities"], "none");
        // Has WIT imports; the legacy no-WIT instantiate probe MUST fail.
        let mut probe = base.clone();
        probe["op"] = json!("probe");
        assert_eq!(handle(&probe, &runner)["error"], "component_failed");
        for (field, value) in [
            ("artifact_sha256",json!("f".repeat(64))),
            ("generation",json!(2)),
            ("installation_id",json!("inst_other")),
            ("plugin_id",json!("com.postmaster.other")),
        ] {
            let mut denied = base.clone();
            denied[field] = value;
            assert_eq!(handle(&denied, &runner)["error"], "stale_or_unavailable");
        }
        let mut attempted = base.clone();
        attempted["grant_id"] = json!(1);
        assert_eq!(handle(&attempted, &runner)["error"], "invalid_request");
        let mut attempted = base.clone();
        attempted["component"] = json!("malicious-binary");
        assert_eq!(handle(&attempted, &runner)["error"], "invalid_request");
    }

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

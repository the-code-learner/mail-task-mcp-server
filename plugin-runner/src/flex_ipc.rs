//! Authenticated, exact-manifest-pinned v10 bounded WIT callback IPC.
//!
//! Separate from legacy 2-slot IPC. The signed Core launcher pins a SHA-256
//! manifest digest and numeric maxima before any guest executes. Callers
//! cannot invent a slot, switch a manifest or change a bound at invocation.
//! Every slot still requires a Core session/ACL/grant recheck at callback.

use crate::RunnerEngine;
use crate::flex_wit::{MAX_FLEX_SLOTS,MIN_FLEX_SLOTS};
use crate::ipc::{
    PROTOCOL_VERSION, MAX_REQUEST_BYTES, MAX_TEST_CONNECTIONS,
    SocketCleanup,private_listener,authenticated_core_peer,
    trusted_core_parent_pid,handle,reject,reply,
};
use serde_json::{json,Value};
use std::io::{BufRead,BufReader,Read};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc,Mutex};
use std::time::Duration;
use wasmtime::{Error,Result};

const WIT_ABI:&str="postmaster:core-services/scalar-services@0.1.0";

pub fn validate_manifest_guard(
    digest:&str,maxima:&[u8],
)->Result<()> {
    if digest.len()!=64 || !digest.bytes().all(|c|
        c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
    ) || !(MIN_FLEX_SLOTS..=MAX_FLEX_SLOTS).contains(&maxima.len())
        || maxima.iter().any(|bound|*bound>7)
    {
        return Err(Error::msg("invalid Core-pinned signed WIT contract bounds"));
    }
    Ok(())
}

pub fn parse_maxima(raw:&str)->Result<Vec<u8>> {
    if !(MIN_FLEX_SLOTS..=MAX_FLEX_SLOTS).contains(&raw.len())
        || !raw.bytes().all(|b|(b'0'..=b'7').contains(&b))
    {
        return Err(Error::msg("unreviewed or unbounded signed WIT scalar maxima"));
    }
    Ok(raw.bytes().map(|b|b-b'0').collect())
}

fn flex_import(
    request:&Value, runner:&RunnerEngine,stream:&mut UnixStream,
    pinned_digest:&str,maxima:&[u8],
)->Value {
    let Some(o)=request.as_object() else {
        return reject("invalid_request");
    };
    if o.len()!=9
        || o.get("op").and_then(Value::as_str)!=Some("multi_service_flex")
        || o.get("v").and_then(Value::as_u64)!=Some(PROTOCOL_VERSION)
        || o.keys().any(|key|!matches!(
            key.as_str(),"v"|"op"|"plugin_id"|"installation_id"
            |"artifact_sha256"|"generation"|"invocation_id"
            |"abi"|"manifest_sha256"
        ))
        || o.get("abi").and_then(Value::as_str)!=Some(WIT_ABI)
        || o.get("manifest_sha256").and_then(Value::as_str)!=Some(pinned_digest)
    {
        return reject("invalid_request");
    }
    let (Some(plugin_id),Some(installation_id),Some(sha),Some(generation),Some(id))=(
        o.get("plugin_id").and_then(Value::as_str),
        o.get("installation_id").and_then(Value::as_str),
        o.get("artifact_sha256").and_then(Value::as_str),
        o.get("generation").and_then(Value::as_u64),
        o.get("invocation_id").and_then(Value::as_str),
    ) else {
        return reject("invalid_request");
    };
    if plugin_id!="com.postmaster.multi-service"
        || id.len()!=32
        || !id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
    {
        return reject("invalid_request");
    }
    let Some(loaded)=runner.lookup(installation_id) else {
        return reject("stale_or_unavailable");
    };
    if loaded.plugin_id!=plugin_id
        || loaded.artifact_sha256!=sha
        || loaded.generation!=generation
    {
        return reject("stale_or_unavailable");
    }
    let bridge=match stream.try_clone() {
        Ok(copy)=>Arc::new(Mutex::new(copy)),
        Err(_)=>return reject("component_failed"),
    };
    let invocation=id.to_owned();
    let callback_id=invocation.clone();
    let expected_digest=pinned_digest.to_owned();
    let expected_maxima=maxima.to_vec();
    let read=move |slot:u32|->Result<u32>{
        let idx=usize::try_from(slot)
            .map_err(|_|Error::msg("invalid flex WIT slot"))?;
        if idx>=expected_maxima.len() {
            return Err(Error::msg("undeclared WIT slot"));
        }
        let mut channel=bridge.lock()
            .map_err(|_|Error::msg("signed WIT Core IPC lock unavailable"))?;
        reply(&mut channel,&json!({
            "v":PROTOCOL_VERSION,"type":"host_import",
            "invocation_id":callback_id,"slot":slot,
            "abi":WIT_ABI,"manifest_sha256":expected_digest,
        }))?;
        let mut reader=BufReader::new(channel.try_clone()?)
            .take((MAX_REQUEST_BYTES+1) as u64);
        let mut frame=Vec::new();
        if reader.read_until(b'\n',&mut frame).is_err()
            || frame.len()>MAX_REQUEST_BYTES
            || frame.last()!=Some(&b'\n')
        {
            return Err(Error::msg("Core signed WIT callback response unavailable"));
        }
        let doc:Value=serde_json::from_slice(&frame)
            .map_err(|_|Error::msg("invalid Core signed WIT callback JSON"))?;
        let Some(o)=doc.as_object() else {
            return Err(Error::msg("nonobject signed WIT Core callback"));
        };
        if o.len()!=8
            || o.get("v").and_then(Value::as_u64)!=Some(PROTOCOL_VERSION)
            || o.get("type").and_then(Value::as_str)!=Some("host_result")
            || o.get("ok").and_then(Value::as_bool)!=Some(true)
            || o.get("invocation_id").and_then(Value::as_str)!=Some(callback_id.as_str())
            || o.get("slot").and_then(Value::as_u64)!=Some(u64::from(slot))
            || o.get("abi").and_then(Value::as_str)!=Some(WIT_ABI)
            || o.get("manifest_sha256").and_then(Value::as_str)!=Some(expected_digest.as_str())
        {
            return Err(Error::msg("Core signed WIT callback rejected/mismatched"));
        }
        let scalar=o.get("value").and_then(Value::as_u64)
            .ok_or_else(||Error::msg("Core signed WIT response type mismatch"))?;
        if scalar>u64::from(expected_maxima[idx]) {
            return Err(Error::msg("Core signed WIT scalar exceeds signed maximum"));
        }
        Ok(scalar as u32)
    };
    match runner.invoke_flex_services(
        installation_id,sha,generation,maxima,read,
    ){
        Ok(proposal)=>json!({
            "ok":true,"generation":loaded.generation,
            "invocation_id":invocation,"proposed_scalar":proposal,
            "capabilities":"signed-bounded-core-services-only",
            "abi":WIT_ABI,"manifest_sha256":pinned_digest,
        }),
        Err(_)=>reject("component_failed"),
    }
}

fn serve_connection(
    mut stream:UnixStream,runner:&RunnerEngine,uid:u32,
    parent_pid:libc::pid_t,digest:&str,maxima:&[u8],
)->Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    if !authenticated_core_peer(&stream,uid,parent_pid)? {
        reply(&mut stream,&reject("unauthorized_peer"))?;
        return Ok(());
    }
    let mut reader=BufReader::new(stream.try_clone()?)
        .take((MAX_REQUEST_BYTES+1) as u64);
    let mut bytes=Vec::new();
    if reader.read_until(b'\n',&mut bytes).is_err()
        || bytes.len()>MAX_REQUEST_BYTES
        || bytes.last()!=Some(&b'\n')
    {
        reply(&mut stream,&reject("invalid_request"))?;
        return Ok(());
    }
    let result=match serde_json::from_slice::<Value>(&bytes) {
        Ok(req) if req.get("op").and_then(Value::as_str)
            ==Some("multi_service_flex")=>
            flex_import(&req,runner,&mut stream,digest,maxima),
        // Exactly the same installed-artifact handshake as the legacy
        // signed Runner. No arbitrary host command/operation allowed.
        Ok(req) if req.get("op").and_then(Value::as_str)
            ==Some("signed_wasm_loaded")=>
            handle(&req,runner),
        _=>reject("invalid_request"),
    };
    reply(&mut stream,&result)
}

pub fn serve_flex_n(
    path:&Path,uid:u32,connections:usize,runner:&RunnerEngine,
    pinned_digest:&str,maxima:&[u8],
)->Result<()> {
    validate_manifest_guard(pinned_digest,maxima)?;
    if uid==0||connections==0||connections>MAX_TEST_CONNECTIONS {
        return Err(Error::msg("untrusted Core UID/connection budget"));
    }
    let parent_pid=trusted_core_parent_pid()?;
    let listener=private_listener(path)?;
    let _cleanup=SocketCleanup(path.to_owned());
    for _ in 0..connections {
        let (stream,_)=listener.accept()?;
        serve_connection(stream,runner,uid,parent_pid,pinned_digest,maxima)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_signed_manifest_guard_never_accepts_arbitrary_slot_vector() {
        let digest="a".repeat(64);
        for case in ["", "53", "531999999", "531x", "5318"] {
            assert!(parse_maxima(case).is_err(), "{case}");
        }
        assert_eq!(parse_maxima("531").unwrap(),vec![5,3,1]);
        assert_eq!(parse_maxima("77777777").unwrap().len(),8);
        assert!(validate_manifest_guard(&digest,&[5,3,1]).is_ok());
        assert!(validate_manifest_guard("A",&[5,3,1]).is_err());
        assert!(validate_manifest_guard(&digest,&[5,9,1]).is_err());
    }
}

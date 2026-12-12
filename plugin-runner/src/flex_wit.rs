//! Strict, optional v10 bounded multi-slot WIT host interface.
//!
//! The single imported function is STILL read-scalar(slot:u32)->u32;
//! no WASI, TCP, raw HTTP or arbitrary Core host imports are introduced.
//! The reviewed signed manifest and trusted Core launcher pin a 3..8-slot
//! vector of scalar upper bounds. The guest can only choose a NUMBER.
//! The Core independently checks every resource, actor and exact grant.

use crate::RunnerEngine;
use wasmtime::{Store, StoreLimits, StoreLimitsBuilder, Error, Result};
use wasmtime::component::Linker;
use wasmtime::error::Context as _;

pub const MAX_FLEX_SLOTS: usize = 8;
pub const MIN_FLEX_SLOTS: usize = 3;

struct BoundedServiceStore {
    limits: StoreLimits,
    read_scalar: Box<dyn Fn(u32)->Result<u32> + Send + Sync>,
    seen: [bool; MAX_FLEX_SLOTS],
    max_values: [u8; MAX_FLEX_SLOTS],
    count: usize,
}

fn validated_maxima(maxima: &[u8]) -> Result<[u8; MAX_FLEX_SLOTS]> {
    if maxima.len() < MIN_FLEX_SLOTS || maxima.len() > MAX_FLEX_SLOTS
        || maxima.iter().any(|value| *value > 7)
    {
        return Err(Error::msg("unreviewed or unbounded WIT scalar slots"));
    }
    let mut bounds=[0_u8; MAX_FLEX_SLOTS];
    bounds[..maxima.len()].copy_from_slice(maxima);
    Ok(bounds)
}

impl RunnerEngine {
    fn new_flex_store<F>(
        &self, maxima: &[u8], read: F,
    ) -> Result<Store<BoundedServiceStore>>
    where F: Fn(u32)->Result<u32> + Send + Sync + 'static
    {
        let limits=StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store=Store::new(&self.engine, BoundedServiceStore {
            limits, read_scalar:Box::new(read),
            seen:[false;MAX_FLEX_SLOTS],
            max_values:validated_maxima(maxima)?,
            count:maxima.len(),
        });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);
        Ok(store)
    }

    fn flex_linker(&self) -> Result<Linker<BoundedServiceStore>> {
        // Absolutely no WASI/HTTP/FS/clock/secrets, only one typed import.
        let mut linker=Linker::<BoundedServiceStore>::new(&self.engine);
        linker.instance("postmaster:core-services/scalar-services@0.1.0")?
            .func_wrap("read-scalar",|mut cx,(slot,):(u32,)|->Result<(u32,)> {
                let idx=usize::try_from(slot)
                    .map_err(|_|Error::msg("invalid WIT slot selector"))?;
                if idx>=cx.data().count {
                    return Err(Error::msg("WIT guest requested an undeclared slot"));
                }
                if cx.data().seen[idx] {
                    return Err(Error::msg("duplicate signed WIT scalar import"));
                }
                // Mark before host call, even if revoked or remote effect fails.
                cx.data_mut().seen[idx]=true;
                let scalar=(cx.data().read_scalar)(slot)
                    .context("Core denied signed WIT scalar callback")?;
                if scalar>u32::from(cx.data().max_values[idx]) {
                    return Err(Error::msg("Core returned out-of-contract WIT value"));
                }
                Ok((scalar,))
            })?;
        Ok(linker)
    }

    /// Reject mismatched WIT binary *before* opening Core's private socket.
    /// No guest exports are executed and no Core service can be read here.
    pub fn validate_flex_abi(
        &self, installation_id:&str, sha:&str,generation:u64,
        maxima:&[u8],
    )->Result<()> {
        let entry=self.plugins.get(installation_id)
            .context("signed bounded WIT component missing")?;
        if entry.identity.artifact_sha256!=sha
            || entry.identity.generation!=generation
            || entry.identity.plugin_id!="com.postmaster.multi-service"
        {
            return Err(Error::msg("signed flex guest identity/generation mismatch"));
        }
        let mut store=self.new_flex_store(maxima, |_|{
            Err(Error::msg("no install-time Core service grants"))
        })?;
        let linker=self.flex_linker()?;
        let instance=linker.instantiate(&mut store,&entry.component)
            .context("signed flex component requires unknown host import")?;
        let _guest=instance.get_typed_func::<(),(u32,)>(
            &mut store,"evaluate-bounded",
        ).context("signed flex component has incompatible typed export")?;
        Ok(())
    }

    /// Call a real guest under strict signed, per-slot bounds.
    ///
    /// The Runner does NOT authorize anything; the one callback is a trusted
    /// Core IPC bridge that checks the signed manifest and original grants.
    pub fn invoke_flex_services<F>(
        &self,installation_id:&str,sha:&str,generation:u64,
        maxima:&[u8],read:F,
    )->Result<u32>
    where F:Fn(u32)->Result<u32> + Send + Sync + 'static
    {
        let entry=self.plugins.get(installation_id)
            .context("signed bounded WIT component missing")?;
        if entry.identity.artifact_sha256!=sha
            || entry.identity.generation!=generation
            || entry.identity.plugin_id!="com.postmaster.multi-service"
        {
            return Err(Error::msg("signed bounded WIT plugin incarnation unavailable"));
        }
        let mut store=self.new_flex_store(maxima,read)?;
        let linker=self.flex_linker()?;
        let instance=linker.instantiate(&mut store,&entry.component)
            .context("signed bounded WIT guest requested forbidden host import")?;
        let guest=instance.get_typed_func::<(),(u32,)>(
            &mut store,"evaluate-bounded",
        ).context("signed bounded WIT export missing")?;
        let (candidate,)=guest.call(&mut store,())
            .context("signed bounded WIT guest trapped or exhausted budget")?;
        guest.post_return(&mut store)
            .context("signed bounded WIT guest post-return failed")?;
        if !(0..maxima.len()).all(|i|store.data().seen[i]) {
            return Err(Error::msg("signed WIT guest omitted an authorized slot"));
        }
        // The numeric proposal is UNTRUSTED and revalidated by Core against
        // actual returned scalar values. Bound only its wire representation.
        if candidate>65535 {
            return Err(Error::msg("signed WIT proposal outside bounded ABI"));
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RunnerEngine,SandboxLimits,VerifiedWasm};
    use sha2::{Digest,Sha256};
    use std::sync::{Arc,Mutex};

    fn new_runner(wat_source:&str)->(RunnerEngine,String) {
        let bytes=wat::parse_str(wat_source).expect("component fixture WAT");
        let digest=format!("{:x}",Sha256::digest(&bytes));
        let mut engine=RunnerEngine::new(SandboxLimits::default()).unwrap();
        engine.load(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_flexdemo123",
            expected_sha256:&digest,component_bytes:&bytes,
        }).unwrap();
        (engine,digest)
    }

    #[test]
    fn actual_three_separate_signed_imports_and_only_numeric_output() {
        let (runner,digest)=new_runner(
            include_str!("../fixtures/core-flex-three-slot.wat")
        );
        runner.validate_flex_abi("inst_flexdemo123",&digest,1,&[5,3,1]).unwrap();
        let calls=Arc::new(Mutex::new(Vec::new()));
        let seen=calls.clone();
        let proposed=runner.invoke_flex_services(
            "inst_flexdemo123",&digest,1,&[5,3,1],
            move |slot| {
                seen.lock().unwrap().push(slot);
                Ok(match slot { 0=>4,1=>2,2=>1,_=>panic!("invalid") })
            },
        ).unwrap();
        assert_eq!(calls.lock().unwrap().as_slice(),[0,1,2]);
        assert_eq!(proposed,1273); // 1000 + 4*64 + 2*8 + 1
    }

    #[test]
    fn declared_limits_reject_overflow_and_unknown_slots() {
        let (runner,sha)=new_runner(
            include_str!("../fixtures/core-flex-three-slot.wat")
        );
        for bad in [
            vec![],vec![5,3],vec![8,3,1],
            vec![1;9],
        ] {
            assert!(runner.validate_flex_abi(
                "inst_flexdemo123",&sha,1,&bad
            ).is_err());
        }
        assert!(runner.invoke_flex_services(
            "inst_flexdemo123",&sha,1,&[5,3,1],
            |_|Ok(7),
        ).is_err());
        assert!(runner.invoke_flex_services(
            "inst_flexdemo123",&sha,2,&[5,3,1],
            |_|Ok(1),
        ).is_err());
        let mutated=include_str!("../fixtures/core-flex-three-slot.wat")
            .replace("(i32.const 2)","(i32.const 7)");
        let (bad_runner,bad_sha)=new_runner(&mutated);
        assert!(bad_runner.invoke_flex_services(
            "inst_flexdemo123",&bad_sha,1,&[5,3,1],
            |_|Ok(1),
        ).is_err());
    }

    #[test]
    fn host_revocation_before_third_import_traps_guest() {
        let (runner,sha)=new_runner(
            include_str!("../fixtures/core-flex-three-slot.wat")
        );
        let calls=Arc::new(Mutex::new(Vec::new()));
        let observed=calls.clone();
        assert!(runner.invoke_flex_services(
            "inst_flexdemo123",&sha,1,&[5,3,1],
            move |slot| {
                observed.lock().unwrap().push(slot);
                if slot==2 {
                    Err(Error::msg("Core revoked original grant"))
                } else {
                    Ok(2)
                }
            },
        ).is_err());
        assert_eq!(calls.lock().unwrap().as_slice(),[0,1,2]);
    }
}

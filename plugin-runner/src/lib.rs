//! Postmaster v10 single-process Wasmtime Component Model runtime foundation.
//!
//! This is an **inert** engine, not a network service or plugin installation
//! endpoint. Guest components get an EMPTY linker: no ambient filesystem,
//! network, secrets, clock, environment, subprocesses or Core credentials.
//! Future host APIs must first pass Core Permission Broker checks.
//!
//! Resource limits are deliberately bounded, but StoreLimits only constrain
//! guest Wasm resources; a separate container-wide cgroup and host I/O
//! resource budgets are still required for production.

pub mod ipc;
pub mod flex_wit;
pub mod flex_ipc;

use wasmtime::error::Context as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use wasmtime::component::{Component, Linker};
use wasmtime::{Config, Engine, Error, Result, Store, StoreLimits, StoreLimitsBuilder};

pub const DEFAULT_LINEAR_MEMORY_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_FUEL: u64 = 10_000_000;
pub const MAX_COMPONENT_BYTES: usize = 32 * 1024 * 1024;

/// Metadata supplied by a trusted installer, not by an executing guest.
/// SHA256 checks integrity only, NOT publisher signature or authorization.
#[derive(Clone, Debug)]
pub struct VerifiedWasm<'a> {
    pub plugin_id: &'a str,
    pub installation_id: &'a str,
    pub expected_sha256: &'a str,
    pub component_bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct SandboxLimits {
    pub linear_memory_bytes: usize,
    pub fuel_per_call: u64,
    pub max_memories: usize,
    pub max_tables: usize,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            linear_memory_bytes: DEFAULT_LINEAR_MEMORY_BYTES,
            fuel_per_call: DEFAULT_FUEL,
            max_memories: 2,
            max_tables: 8,
        }
    }
}

impl SandboxLimits {
    fn validate(&self) -> Result<()> {
        if self.linear_memory_bytes == 0
            || self.linear_memory_bytes > 512 * 1024 * 1024
            || self.fuel_per_call == 0
            || self.max_memories == 0
            || self.max_memories > 8
            || self.max_tables == 0
            || self.max_tables > 128
        {
            return Err(Error::msg("invalid sandbox limits"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedPlugin {
    pub plugin_id: String,
    pub installation_id: String,
    pub artifact_sha256: String,
    pub generation: u64,
}

struct CompiledPlugin {
    identity: LoadedPlugin,
    component: Arc<Component>,
}

#[derive(Debug)]
struct PluginStore {
    limits: StoreLimits,
}

/// Dedicated Store for the ONLY host-provided Core import in this development
/// fixture. No WASI or other Linker imports are installed.
struct BrokeredImportStore {
    limits: StoreLimits,
    read_engagement: Box<dyn Fn() -> Result<u32> + Send + Sync>,
    imported: bool,
}

/// Fresh Store for the development typed multi-service WIT import. Only
/// numeric slot IDs cross the guest ABI; Core defines the approved mapping.
struct MultiServiceStore {
    limits: StoreLimits,
    read_scalar: Box<dyn Fn(u32) -> Result<u32> + Send + Sync>,
    seen: [bool; 2],
}

pub struct RunnerEngine {
    engine: Engine,
    plugins: BTreeMap<String, CompiledPlugin>,
    revision: u64,
    limits: SandboxLimits,
}

impl RunnerEngine {
    /// Exactly one Wasmtime engine shared across all plugin components.
    pub fn new(limits: SandboxLimits) -> Result<Self> {
        limits.validate()?;
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        let engine = Engine::new(&config).context("cannot initialize Wasmtime engine")?;
        Ok(Self {
            engine,
            plugins: BTreeMap::new(),
            revision: 0,
            limits,
        })
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn count(&self) -> usize {
        self.plugins.len()
    }

    pub fn lookup(&self, installation_id: &str) -> Option<LoadedPlugin> {
        self.plugins
            .get(installation_id)
            .map(|entry| entry.identity.clone())
    }

    /// Compile bytes into Wasmtime metadata. Does NOT instantiate or execute
    /// code; the compiled module may be reused across multiple calls.
    pub fn load(&mut self, artifact: VerifiedWasm<'_>) -> Result<LoadedPlugin> {
        if !valid_plugin_id(artifact.plugin_id)
            || !valid_installation_id(artifact.installation_id)
        {
            return Err(Error::msg("invalid plugin/installation identity"));
        }
        if artifact.component_bytes.is_empty()
            || artifact.component_bytes.len() > MAX_COMPONENT_BYTES
        {
            return Err(Error::msg("invalid component size"));
        }
        if artifact.expected_sha256.len() != 64
            || !artifact
                .expected_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(Error::msg("invalid expected artifact digest"));
        }
        let calculated = format!("{:x}", Sha256::digest(artifact.component_bytes));
        if calculated != artifact.expected_sha256 {
            return Err(Error::msg("component digest mismatch"));
        }
        if self.plugins.iter().any(|(id, entry)| {
            id != artifact.installation_id && entry.identity.plugin_id == artifact.plugin_id
        }) {
            return Err(Error::msg("plugin already registered under another installation"));
        }
        let component = Component::from_binary(&self.engine, artifact.component_bytes)
            .context("artifact is not a valid Wasm component")?;
        let next = self.revision.checked_add(1).context("registry revision overflow")?;
        let identity = LoadedPlugin {
            plugin_id: artifact.plugin_id.to_owned(),
            installation_id: artifact.installation_id.to_owned(),
            artifact_sha256: calculated,
            generation: next,
        };
        // Failure-atomic: old incarnation remains installed if verification or
        // compilation fails. Only validated artifacts are committed.
        self.plugins.insert(
            identity.installation_id.clone(),
            CompiledPlugin {
                identity: identity.clone(),
                component: Arc::new(component),
            },
        );
        self.revision = next;
        Ok(identity)
    }

    /// Install a Core-verified external Component Model at a specific
    /// monotonically increasing installation generation.
    ///
    /// Only a NEW EMPTY Runner can select this generation. The generation
    /// comes from the authenticated Core upgrade's durable SQLite commit;
    /// guest WASM code has no access to this API or generation selector.
    /// On any verification/compile failure, the empty Runner remains
    /// untouched and cannot expose a partially loaded plugin.
    pub fn load_external_at_generation(
        &mut self, artifact: VerifiedWasm<'_>, generation: u64,
    ) -> Result<LoadedPlugin> {
        if !self.plugins.is_empty() || self.revision != 0
            || generation < 1 || generation > 1_000_000
        {
            return Err(Error::msg("invalid external Core generation or nonempty Runner"));
        }
        self.revision = generation - 1;
        match self.load(artifact) {
            Ok(loaded) if loaded.generation == generation => Ok(loaded),
            Ok(_) => {
                self.revision = 0;
                Err(Error::msg("external Runner generation mismatch"))
            }
            Err(err) => {
                self.revision = 0;
                Err(err)
            }
        }
    }

    /// Retire the exact code generation. An old install cannot unload an
    /// updated incarnation that reused its installation ID.
    pub fn unload_exact(&mut self, installation_id: &str, digest: &str) -> bool {
        if self
            .plugins
            .get(installation_id)
            .is_some_and(|entry| entry.identity.artifact_sha256 == digest)
        {
            self.plugins.remove(installation_id);
            self.revision += 1;
            return true;
        }
        false
    }

    /// Prove that a guest can be instantiated with zero host capabilities.
    /// No guest-provided HTTP, filesystem, WASI, clocks or cross-plugin imports.
    ///
    /// Real tool invocation and persistent guest state are NOT wired yet;
    /// each call uses a separate Store to avoid sharing mutable guest state.
    pub fn probe_instantiate(&self, installation_id: &str, digest: &str) -> Result<()> {
        let entry = self
            .plugins
            .get(installation_id)
            .context("plugin is not installed")?;
        if entry.identity.artifact_sha256 != digest {
            return Err(Error::msg("stale plugin artifact"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, PluginStore { limits });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);

        // Deliberately empty; do not attach default WASI HTTP or filesystem
        // imports. An imported host capability must fail to instantiate.
        let linker = Linker::<PluginStore>::new(&self.engine);
        let _guest = linker
            .instantiate(&mut store, &entry.component)
            .context("guest needs unavailable host imports or cannot instantiate")?;
        Ok(())
    }


    /// Call the fixed v0.1.0 WIT CRM proposal export in a NEW isolated Store.
    ///
    /// The result is untrusted data and conveys NO authority to write Core
    /// contacts. It is intentionally limited to a small numeric ABI. The
    /// brokered Core host must validate both proposal and grant at commit.
    pub fn invoke_proposal(
        &self,
        installation_id: &str,
        digest: &str,
        generation: u64,
        engagement_level: u32,
    ) -> Result<u32> {
        if engagement_level > 5 {
            return Err(Error::msg("engagement level out of bounds"));
        }
        let entry = self.plugins.get(installation_id)
            .context("plugin is not installed")?;
        if entry.identity.artifact_sha256 != digest || entry.identity.generation != generation {
            return Err(Error::msg("stale plugin incarnation"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, PluginStore { limits });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);
        // No WASI, filesystem, HTTP, secrets or Core service imports.
        let linker = Linker::<PluginStore>::new(&self.engine);
        let instance = linker.instantiate(&mut store, &entry.component)
            .context("guest requires forbidden host capability")?;
        let guest = instance.get_typed_func::<(u32,), (u32,)>(
            &mut store, "propose-priority"
        ).context("required WIT export missing or type mismatched")?;
        let (candidate,) = guest.call(&mut store, (engagement_level,))
            .context("guest execution failed or exhausted budget")?;
        guest.post_return(&mut store)
            .context("guest post-return cleanup failed")?;
        Ok(candidate)
    }

    /// Invoke an IMPORT-FREE typed WIT extension proposal in a fresh Store.
    ///
    /// Surface kinds are fixed by the Core host:
    /// event=0, filter=1, guard=2, service=3, provider=4, ui_slot=5.
    /// Input is intentionally a small host-sanitized u32, NOT guest-controlled
    /// Core data. The return is an untrusted proposal, never a Core action.
    ///
    /// Every call gets bounded Wasm fuel and linear memory. Epoch interruption
    /// is configured; the smoke IPC is serial and does NOT yet provide a
    /// hard worker kill / container cgroup boundary for production.
    pub fn invoke_extension(
        &self,
        installation_id: &str,
        digest: &str,
        generation: u64,
        surface_kind: u32,
        scalar_input: u32,
    ) -> Result<u32> {
        if surface_kind > 5 || scalar_input > 7 {
            return Err(Error::msg("unrecognized extension kind or input budget"));
        }
        let entry = self.plugins.get(installation_id)
            .context("plugin is not installed")?;
        if entry.identity.artifact_sha256 != digest || entry.identity.generation != generation {
            return Err(Error::msg("stale extension plugin incarnation"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, PluginStore { limits });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);

        // Absolutely no WASI, filesystem, HTTP, contacts, Core service
        // imports or cross-plugin capabilities are exposed to this fixture.
        let linker = Linker::<PluginStore>::new(&self.engine);
        let instance = linker.instantiate(&mut store, &entry.component)
            .context("extension requests unavailable host imports")?;
        let guest = instance.get_typed_func::<(u32, u32), (u32,)>(
            &mut store, "evaluate-extension"
        ).context("typed extension WIT export unavailable or mismatched")?;
        let (proposal,) = guest.call(&mut store, (surface_kind, scalar_input))
            .context("extension guest trapped or exhausted fuel")?;
        guest.post_return(&mut store)
            .context("extension guest cleanup failed")?;
        Ok(proposal)
    }

    /// Actual typed source event envelope, fixed import-free fixture only.
    /// No source plaintext, WASI, filesystem, network or effect permission.
    pub fn invoke_native_event_v1(
        &self, installation_id: &str, digest: &str, generation: u64,
        kind: u32, words: [u64; 8],
    ) -> Result<u64> {
        if !(1..=4).contains(&kind) {
            return Err(Error::msg("unrecognized native event kind"));
        }
        let entry=self.plugins.get(installation_id).context("plugin is not installed")?;
        if entry.identity.plugin_id!="com.postmaster.extensions"
            || entry.identity.artifact_sha256!=digest || entry.identity.generation!=generation
        {
            return Err(Error::msg("stale native event fixture incarnation"));
        }
        let limits=StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables).instances(16).build();
        let mut store=Store::new(&self.engine,PluginStore{limits});
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);
        let linker=Linker::<PluginStore>::new(&self.engine);
        let instance=linker.instantiate(&mut store,&entry.component)
            .context("native event requires empty host imports")?;
        let guest=instance.get_typed_func::<(u32,u64,u64,u64,u64,u64,u64,u64,u64),(u64,)>(
            &mut store,"evaluate-native-event-v1",
        ).context("native event WIT contract mismatch")?;
        let (value,)=guest.call(&mut store,(kind,words[0],words[1],words[2],words[3],
            words[4],words[5],words[6],words[7]))?;
        guest.post_return(&mut store)?;
        Ok(value)
    }

    /// Invoke an actual guest-initiated Component Model host import.
    ///
    /// The callback is a trusted Core-only bridge. The guest calls the
    /// "read-engagement" import with NO resource/capability/tenant arguments.
    /// The host bridge routes the request over authenticated Unix IPC, where
    /// Core rechecks its session, actor ACL, scoped grant and domain revision.
    /// Only one import is allowed per invocation, even for hostile guests.
    /// Failed/broad/missing Core approval traps without returning data.
    pub fn invoke_brokered_contact<F>(
        &self,
        installation_id: &str,
        digest: &str,
        generation: u64,
        host_read: F,
    ) -> Result<u32>
    where
        F: Fn() -> Result<u32> + Send + Sync + 'static,
    {
        let entry = self.plugins.get(installation_id)
            .context("brokered contact plugin is not installed")?;
        if entry.identity.artifact_sha256 != digest || entry.identity.generation != generation {
            return Err(Error::msg("stale brokered contact incarnation"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, BrokeredImportStore {
            limits, read_engagement: Box::new(host_read), imported: false,
        });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);

        // A SINGLE narrowly-typed Core import. Never use a default WASI
        // linker or dynamically define guest-requested capabilities here.
        let mut linker = Linker::<BrokeredImportStore>::new(&self.engine);
        linker.instance("postmaster:brokered-contact/contact-read@0.1.0")?
            .func_wrap("read-engagement", |mut cx, (): ()| {
                if cx.data().imported {
                    return Err(Error::msg("contact host import may run only once"));
                }
                cx.data_mut().imported = true;
                let scalar = (cx.data().read_engagement)()
                    .context("Core contact host import refused")?;
                if scalar > 5 {
                    return Err(Error::msg("Core returned out-of-bounds WIT contact scalar"));
                }
                Ok((scalar,))
            })?;

        let instance = linker.instantiate(&mut store, &entry.component)
            .context("guest requests unapproved WIT host imports")?;
        let guest = instance.get_typed_func::<(), (u32,)>(
            &mut store, "evaluate-contact",
        ).context("brokered contact WIT export missing or mismatch")?;
        let (candidate,) = guest.call(&mut store, ())
            .context("guest import denied, trapped or exhausted fuel")?;
        if !store.data().imported {
            return Err(Error::msg("guest returned without brokered contact import"));
        }
        if !(48..=53).contains(&candidate) {
            return Err(Error::msg("untrusted guest contact proposal invalid"));
        }
        Ok(candidate)
    }

    /// Validate the installed signed-publisher Component Model's exact
    /// declared development WIT import and export ABI BEFORE permitting Core
    /// installation activation. Never execute the guest evaluate export or
    /// disclose Core data at this stage. Unknown/WASI/HTTP/File imports and
    /// incorrect function signatures fail during instantiation.
    ///
    /// The Core is responsible for Ed25519 publisher verification; SHA256
    /// and ABI checks performed here do NOT establish publisher trust.
    pub fn validate_multi_service_abi(
        &self, installation_id: &str, digest: &str, generation: u64,
    ) -> Result<()> {
        let entry = self.plugins.get(installation_id)
            .context("verified external WIT component not installed")?;
        if entry.identity.artifact_sha256 != digest
            || entry.identity.generation != generation
            || entry.identity.plugin_id != "com.postmaster.multi-service"
        {
            return Err(Error::msg("invalid external WIT plugin incarnation"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, MultiServiceStore {
            limits,
            read_scalar: Box::new(|_| Err(Error::msg("Core WIT service not authorized at install"))),
            seen: [false, false],
        });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);
        let mut linker = Linker::<MultiServiceStore>::new(&self.engine);
        linker.instance("postmaster:core-services/scalar-services@0.1.0")?
            .func_wrap("read-scalar", |mut cx, (slot,): (u32,)| -> Result<(u32,)> {
                if slot > 1 {
                    return Err(Error::msg("unsupported WIT install-time slot"));
                }
                cx.data_mut().seen[slot as usize] = true;
                Err(Error::msg("no install-time Core service grants"))
            })?;
        let instance = linker.instantiate(&mut store, &entry.component)
            .context("signed component requires unavailable WIT host imports")?;
        let _guest = instance.get_typed_func::<(), (u32,)>(
            &mut store, "evaluate",
        ).context("signed component lacks expected typed WIT export")?;
        Ok(())
    }

    /// Evaluate a genuine Wasmtime Component Model guest with TWO separate
    /// Core-read service requests; the guest chooses each slot.
    ///
    /// The Runner has no permission ledger or resources. It rejects
    /// unknown/duplicate slots and validates every Core response type/range.
    /// The trusted Core host callback rechecks independently approved grants
    /// for each service. Only a fixed development component is loaded.
    pub fn invoke_multi_service<F>(
        &self, installation_id: &str, digest: &str,
        generation: u64, read_scalar: F,
    ) -> Result<u32>
    where
        F: Fn(u32) -> Result<u32> + Send + Sync + 'static,
    {
        let entry = self.plugins.get(installation_id)
            .context("multi-service plugin not installed")?;
        if entry.identity.artifact_sha256 != digest
            || entry.identity.generation != generation
            || entry.identity.plugin_id != "com.postmaster.multi-service"
        {
            return Err(Error::msg("unrecognized or stale multi-service plugin"));
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.linear_memory_bytes)
            .memories(self.limits.max_memories)
            .tables(self.limits.max_tables)
            .instances(16)
            .build();
        let mut store = Store::new(&self.engine, MultiServiceStore {
            limits, read_scalar: Box::new(read_scalar), seen: [false, false],
        });
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call)?;
        store.set_epoch_deadline(1);

        // Only the single typed scalar-service interface; never attach
        // WASI, filesystem, HTTP, arbitrary Core services or grant APIs.
        let mut linker = Linker::<MultiServiceStore>::new(&self.engine);
        linker.instance("postmaster:core-services/scalar-services@0.1.0")?
            .func_wrap("read-scalar", |mut cx, (slot,): (u32,)| {
                let idx = usize::try_from(slot)
                    .map_err(|_| Error::msg("unsupported Core service selector"))?;
                if idx >= 2 {
                    return Err(Error::msg("unsupported Core service selector"));
                }
                if cx.data().seen[idx] {
                    return Err(Error::msg("duplicate Core service import"));
                }
                cx.data_mut().seen[idx] = true;
                let scalar = (cx.data().read_scalar)(slot)
                    .context("Core refused selected service import")?;
                let max = if idx == 0 { 5 } else { 3 };
                if scalar > max {
                    return Err(Error::msg("Core service scalar beyond typed range"));
                }
                Ok((scalar,))
            })?;

        let instance = linker.instantiate(&mut store, &entry.component)
            .context("multi-service guest requests unapproved host imports")?;
        let guest = instance.get_typed_func::<(), (u32,)>(
            &mut store, "evaluate",
        ).context("typed multi-service WIT export missing")?;
        let (candidate,) = guest.call(&mut store, ())
            .context("multi-service WIT guest trapped or denied")?;
        guest.post_return(&mut store)
            .context("multi-service guest cleanup failed")?;
        if store.data().seen != [true, true] {
            return Err(Error::msg("guest omitted approved multi-service callback"));
        }
        if !(100..=143).contains(&candidate) {
            return Err(Error::msg("untrusted multi-service proposal invalid"));
        }
        Ok(candidate)
    }

    pub fn tick_epoch(&self) {
        // Production lifecycle will call this from a bounded Tokio timer.
        self.engine.increment_epoch();
    }
}

fn valid_plugin_id(value: &str) -> bool {
    if value.len() < 5 || value.len() > 128 || !value.contains('.') {
        return false;
    }
    value.split('.').all(|segment| {
        !segment.is_empty()
            && segment.as_bytes()[0].is_ascii_lowercase()
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn valid_installation_id(value: &str) -> bool {
    value.strip_prefix("inst_").is_some_and(|tail| {
        (8..=64).contains(&tail.len())
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn component() -> Vec<u8> {
        wat::parse_str("(component)").expect("valid minimal Wasm component")
    }

    fn digest(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn two_components_load_and_instantiate_without_host_imports() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = component();
        let sha = digest(&bytes);
        let first = runner
            .load(VerifiedWasm {
                plugin_id: "com.example.alpha",
                installation_id: "inst_alpha123",
                expected_sha256: &sha,
                component_bytes: &bytes,
            })
            .unwrap();
        let second = runner
            .load(VerifiedWasm {
                plugin_id: "com.example.beta",
                installation_id: "inst_beta1234",
                expected_sha256: &sha,
                component_bytes: &bytes,
            })
            .unwrap();
        assert_eq!(runner.count(), 2);
        for _ in 0..3 {
            runner
                .probe_instantiate(&first.installation_id, &first.artifact_sha256)
                .unwrap();
            runner
                .probe_instantiate(&second.installation_id, &second.artifact_sha256)
                .unwrap();
        }
        assert_eq!(runner.count(), 2);
    }

    #[test]
    fn invalid_digest_or_binary_rejected_without_state_change() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = component();
        let bad = runner.load(VerifiedWasm {
            plugin_id: "com.example.alpha",
            installation_id: "inst_alpha123",
            expected_sha256: &"a".repeat(64),
            component_bytes: &bytes,
        });
        assert!(bad.is_err());
        assert_eq!(runner.revision(), 0);
        let not_component = b"not a wasm component";
        let bad2 = runner.load(VerifiedWasm {
            plugin_id: "com.example.alpha",
            installation_id: "inst_alpha123",
            expected_sha256: &digest(not_component),
            component_bytes: not_component,
        });
        assert!(bad2.is_err());
        assert_eq!(runner.count(), 0);
    }

    #[test]
    fn stale_digest_cannot_unload_updated_plugin() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = component();
        let old = runner
            .load(VerifiedWasm {
                plugin_id: "com.example.alpha",
                installation_id: "inst_alpha123",
                expected_sha256: &digest(&bytes),
                component_bytes: &bytes,
            })
            .unwrap();
        // Another valid minimal component with distinct bytes/digest.
        let newer = wat::parse_str("(component (type (func)))").unwrap();
        let changed = runner
            .load(VerifiedWasm {
                plugin_id: "com.example.alpha",
                installation_id: "inst_alpha123",
                expected_sha256: &digest(&newer),
                component_bytes: &newer,
            })
            .unwrap();
        assert_ne!(old.artifact_sha256, changed.artifact_sha256);
        assert!(changed.generation > old.generation);
        assert!(!runner.unload_exact(&old.installation_id, &old.artifact_sha256));
        assert_eq!(runner.count(), 1);
        assert!(runner.unload_exact(&changed.installation_id, &changed.artifact_sha256));
        assert_eq!(runner.count(), 0);
    }


    #[test]
    fn actual_wit_typed_guest_proposal_returns_untrusted_data() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let component_bytes = wat::parse_str(include_str!("../fixtures/crm-proposal.wat"))
            .expect("fixture must be valid Component WAT");
        let digest = digest(&component_bytes);
        let identity = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.crm",
            installation_id: "inst_crm12345",
            expected_sha256: &digest,
            component_bytes: &component_bytes,
        }).unwrap();
        // This is a genuine call into component exported function, not probe.
        assert_eq!(runner.invoke_proposal(
            &identity.installation_id, &digest, identity.generation, 2
        ).unwrap(), 3);
        // An untrusted guest can return a forbidden value: Core must reject.
        assert_eq!(runner.invoke_proposal(
            &identity.installation_id, &digest, identity.generation, 5
        ).unwrap(), 99);
        assert!(runner.invoke_proposal(
            &identity.installation_id, &digest, identity.generation + 1, 2
        ).is_err());
        assert!(runner.invoke_proposal(
            &identity.installation_id, &"a".repeat(64), identity.generation, 2
        ).is_err());
        assert!(runner.invoke_proposal(
            &identity.installation_id, &digest, identity.generation, 6
        ).is_err());
        assert_eq!(runner.count(), 1);
    }
    #[test]
    fn six_real_wit_extension_kinds_are_typed_and_import_free() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = wat::parse_str(include_str!("../fixtures/extension-proposal.wat"))
            .expect("valid WIT extension Component Model fixture");
        let digest = digest(&bytes);
        let loaded = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.extensions",
            installation_id: "inst_extensions123",
            expected_sha256: &digest,
            component_bytes: &bytes,
        }).unwrap();
        assert_eq!(loaded.generation, 1);
        for kind in 0..=5 {
            assert_eq!(runner.invoke_extension(
                &loaded.installation_id, &digest, loaded.generation, kind, 3,
            ).unwrap(), 16 * kind + 3);
        }
        assert_eq!(runner.count(), 1);
    }

    #[test]
    fn extension_runner_rejects_stale_identity_wrong_input_and_untyped_export() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = wat::parse_str(include_str!("../fixtures/extension-proposal.wat")).unwrap();
        let digest = digest(&bytes);
        let loaded = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.extensions",
            installation_id: "inst_extensions123",
            expected_sha256: &digest,
            component_bytes: &bytes,
        }).unwrap();
        for (sha, test_generation, kind, value) in [
            (digest.as_str(), loaded.generation + 1, 0, 3),
            ("bad", loaded.generation, 0, 3),
            (digest.as_str(), loaded.generation, 6, 3),
            (digest.as_str(), loaded.generation, 0, 8),
        ] {
            assert!(runner.invoke_extension(
                &loaded.installation_id, sha, test_generation, kind, value
            ).is_err());
        }
        let wrong_wit = wat::parse_str(include_str!("../fixtures/crm-proposal.wat")).unwrap();
        let wrong_digest = format!("{:x}", Sha256::digest(&wrong_wit));
        runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.crm",
            installation_id: "inst_crm12345",
            expected_sha256: &wrong_digest,
            component_bytes: &wrong_wit,
        }).unwrap();
        assert!(runner.invoke_extension(
            "inst_crm12345", &wrong_digest, 2, 0, 3,
        ).is_err());
        assert_eq!(runner.count(), 2);
    }

    #[test]
    fn extension_infinite_loop_exhausts_fuel_without_host_imports() {
        let limits = SandboxLimits {
            fuel_per_call: 100_000,
            ..SandboxLimits::default()
        };
        let mut runner = RunnerEngine::new(limits).unwrap();
        let malicious_wat = r#"
          (component
            (core module $loop
              (func (export "evaluate-extension") (param i32 i32) (result i32)
                (loop $again (br $again))
                (i32.const 0)
              )
            )
            (core instance $instance (instantiate $loop))
            (func (export "evaluate-extension")
              (param "surface-kind" u32)
              (param "scalar-input" u32)
              (result u32)
              (canon lift (core func $instance "evaluate-extension"))
            )
          )"#;
        let bytes = wat::parse_str(malicious_wat).unwrap();
        let digest = digest(&bytes);
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.extensions",
            installation_id: "inst_extensions123",
            expected_sha256: &digest,
            component_bytes: &bytes,
        }).unwrap();
        assert!(runner.invoke_extension(
            &id.installation_id, &digest, id.generation, 2, 1,
        ).is_err());
    }

    #[test]
    fn real_component_guest_invokes_only_one_brokered_import() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat"))
            .expect("valid WIT Component Model import fixture");
        let sha = digest(&bytes);
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.brokered-contact",
            installation_id: "inst_brokered123",
            expected_sha256: &sha, component_bytes: &bytes,
        }).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let result = runner.invoke_brokered_contact(
            &id.installation_id, &sha, id.generation,
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(4)
            },
        ).unwrap();
        assert_eq!(result, 52);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(runner.invoke_brokered_contact(
            &id.installation_id, &sha, id.generation + 1, || Ok(4),
        ).is_err());
        assert!(runner.invoke_brokered_contact(
            &id.installation_id, &"a".repeat(64), id.generation, || Ok(4),
        ).is_err());
        assert!(runner.invoke_brokered_contact(
            &id.installation_id, &sha, id.generation, || Ok(9),
        ).is_err());
        assert!(runner.invoke_brokered_contact(
            &id.installation_id, &sha, id.generation,
            || Err(Error::msg("Core denies explicit contact read")),
        ).is_err());
    }

    #[test]
    fn externally_signed_upgrade_generation_never_inherits_previous_runner_state() {
        let bytes = wat::parse_str(include_str!("../fixtures/core-multi-service.wat")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        assert!(runner.load_external_at_generation(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_signed_v10upgrade",
            expected_sha256:&"f".repeat(64),component_bytes:&bytes,
        },5).is_err());
        assert_eq!(runner.revision(),0);
        assert_eq!(runner.count(),0);
        assert!(runner.load_external_at_generation(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_signed_v10upgrade",
            expected_sha256:&digest,component_bytes:&bytes,
        },0).is_err());
        let installed=runner.load_external_at_generation(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_signed_v10upgrade",
            expected_sha256:&digest,component_bytes:&bytes,
        },5).unwrap();
        assert_eq!(installed.generation,5);
        assert_eq!(runner.revision(),5);
        runner.validate_multi_service_abi(&installed.installation_id,&digest,5).unwrap();
        assert!(runner.invoke_multi_service(
            &installed.installation_id,&digest,4, |_| Ok(0),
        ).is_err());
        assert!(runner.load_external_at_generation(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_signed_other",
            expected_sha256:&digest,component_bytes:&bytes,
        },6).is_err());
        assert!(runner.load_external_at_generation(VerifiedWasm {
            plugin_id:"com.postmaster.multi-service",
            installation_id:"inst_signed_other",
            expected_sha256:&digest,component_bytes:&bytes,
        },1_000_001).is_err());
        assert_eq!(runner.lookup(&installed.installation_id).unwrap().generation,5);
    }

    #[test]
    fn externally_loaded_component_requires_exact_dev_wit_abi_before_activation() {
        let data = wat::parse_str(include_str!("../fixtures/core-multi-service.wat")).unwrap();
        let digest = format!("{:x}", Sha256::digest(&data));
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let loaded = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_extsigned123",
            expected_sha256: &digest, component_bytes: &data,
        }).unwrap();
        assert_eq!(loaded.generation, 1);
        assert!(runner.validate_multi_service_abi(
            &loaded.installation_id, &digest, 1,
        ).is_ok());
        assert!(runner.validate_multi_service_abi(
            &loaded.installation_id, &digest, 2,
        ).is_err());
        assert!(runner.validate_multi_service_abi(
            &loaded.installation_id, &"f".repeat(64), 1,
        ).is_err());
        // Valid WASM Component Model but not this required import/export ABI:
        // loading alone is NOT sufficient to activate the installed plugin.
        let empty = wat::parse_str("(component)").unwrap();
        let empty_digest = format!("{:x}", Sha256::digest(&empty));
        let mut isolated = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let plain = isolated.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_emptycomponent",
            expected_sha256: &empty_digest,
            component_bytes: &empty,
        }).unwrap();
        assert!(isolated.validate_multi_service_abi(
            &plain.installation_id, &empty_digest, 1,
        ).is_err());
    }

    #[test]
    fn genuine_component_guest_selects_two_independently_mediated_core_services() {
        use std::sync::Mutex;
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = wat::parse_str(include_str!("../fixtures/core-multi-service.wat"))
            .expect("valid typed WIT multi-service component fixture");
        let sha = digest(&bytes);
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.multi-service",
            installation_id: "inst_multi1234",
            expected_sha256: &sha, component_bytes: &bytes,
        }).unwrap();
        let called = Arc::new(Mutex::new(Vec::<u32>::new()));
        let observed = called.clone();
        let proposal = runner.invoke_multi_service(
            &id.installation_id, &sha, id.generation,
            move |slot| {
                observed.lock().unwrap().push(slot);
                match slot {
                    0 => Ok(4),
                    1 => Ok(2),
                    _ => Err(Error::msg("forbidden slot")),
                }
            },
        ).unwrap();
        assert_eq!(proposal, 134);
        assert_eq!(*called.lock().unwrap(), vec![0, 1]);
        assert!(runner.probe_instantiate(&id.installation_id, &sha).is_err());
        assert!(runner.invoke_multi_service(
            &id.installation_id, &sha, id.generation+1, |_| Ok(0),
        ).is_err());
        assert!(runner.invoke_multi_service(
            &id.installation_id, &"a".repeat(64), id.generation, |_| Ok(0),
        ).is_err());
        assert!(runner.invoke_multi_service(
            &id.installation_id, &sha, id.generation, |slot| {
                if slot == 0 { Ok(3) } else { Err(Error::msg("priority grant denied")) }
            },
        ).is_err());
        assert!(runner.invoke_multi_service(
            &id.installation_id, &sha, id.generation, |_| Ok(7),
        ).is_err());
    }

    #[test]
    fn brokered_import_guest_cannot_use_unrelated_empty_linker() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = wat::parse_str(include_str!("../fixtures/brokered-contact-import.wat")).unwrap();
        let sha = digest(&bytes);
        let id = runner.load(VerifiedWasm {
            plugin_id: "com.postmaster.brokered-contact",
            installation_id: "inst_brokered123",
            expected_sha256: &sha, component_bytes: &bytes,
        }).unwrap();
        // An imported Core service is unavailable through all older,
        // zero-import paths. No implicit capability inheritance.
        assert!(runner.probe_instantiate(&id.installation_id, &sha).is_err());
        assert!(runner.invoke_extension(
            &id.installation_id, &sha, id.generation, 3, 4,
        ).is_err());
    }

    #[test]
    fn invalid_limits_rejected_before_startup() {
        let limits = SandboxLimits {
            linear_memory_bytes: 0,
            ..SandboxLimits::default()
        };
        assert!(RunnerEngine::new(limits).is_err());
    }

    #[test]
    fn duplicate_plugin_id_is_rejected_between_installations() {
        let mut runner = RunnerEngine::new(SandboxLimits::default()).unwrap();
        let bytes = component();
        let sha = digest(&bytes);
        runner
            .load(VerifiedWasm {
                plugin_id: "com.example.alpha",
                installation_id: "inst_alpha123",
                expected_sha256: &sha,
                component_bytes: &bytes,
            })
            .unwrap();
        assert!(runner
            .load(VerifiedWasm {
                plugin_id: "com.example.alpha",
                installation_id: "inst_beta1234",
                expected_sha256: &sha,
                component_bytes: &bytes,
            })
            .is_err());
        assert_eq!(runner.revision(), 1);
    }
}

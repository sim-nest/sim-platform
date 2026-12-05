// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ubuntu realization of the run-owned loader domain port.

use sim_kernel::{Cx, Error, LibLoader, Result, Symbol};
use sim_run_loaders::{
    BinaryPackLoader, LispSourceLoader, LoadOutcome, LoadRequest, LoaderKind, LoaderPort,
    NativeDylibLoader, StaticRegistry, WasmLoader,
};
use std::io::Read;
use std::sync::Arc;

const NATIVE: &str = "native-v1";
const WASM: &str = "wasm-v1";
const SOURCE: &str = "source-v1";
const STATIC: &str = "static-v1";
fn kind(name: &str) -> LoaderKind {
    LoaderKind::new(Symbol::qualified("loader", name))
}

/// Full loader service installed by an Ubuntu capsule after bootstrap.
pub struct UbuntuLoaderPort {
    native: NativeDylibLoader,
    wasm: WasmLoader,
    source: LispSourceLoader,
    binary: BinaryPackLoader,
    static_registry: StaticRegistry,
}

impl Default for UbuntuLoaderPort {
    fn default() -> Self {
        Self {
            native: NativeDylibLoader,
            wasm: WasmLoader::new(Arc::new(sim_wasm_abi::WasmiRuntime::new())),
            source: LispSourceLoader::default(),
            binary: BinaryPackLoader,
            static_registry: StaticRegistry::default(),
        }
    }
}

impl UbuntuLoaderPort {
    /// Registers an exact AOT artifact factory as capsule data.
    pub fn register_static(
        &self,
        artifact: Symbol,
        factory: impl Fn() -> Box<dyn sim_kernel::Lib> + Send + Sync + 'static,
    ) {
        self.static_registry.register(artifact, factory);
    }
    fn mechanism(&self, request: &LoadRequest) -> Result<&dyn LibLoader> {
        if request.kind == kind(NATIVE) {
            Ok(&self.native)
        } else if request.kind == kind(WASM) {
            Ok(&self.wasm)
        } else if request.kind == kind(SOURCE) && self.source.can_load(&request.source) {
            Ok(&self.source)
        } else if request.kind == kind(SOURCE) && self.binary.can_load(&request.source) {
            Ok(&self.binary)
        } else {
            Err(Error::HostError(format!(
                "Ubuntu capsule rejected loader kind {} or its exact source",
                request.kind.symbol()
            )))
        }
    }
}

impl LoaderPort for UbuntuLoaderPort {
    fn loader_kinds(&self) -> Vec<LoaderKind> {
        [NATIVE, WASM, SOURCE, STATIC]
            .into_iter()
            .map(kind)
            .collect()
    }
    fn realize(&self, cx: &mut Cx, request: LoadRequest) -> Result<LoadOutcome> {
        if request.kind == kind(STATIC) {
            let artifact = sim_run_loaders::static_artifact(&request.source)?.ok_or_else(|| {
                Error::HostError("Ubuntu static loader rejected the exact source".into())
            })?;
            return self.static_registry.realize(&artifact);
        }
        let mechanism = self.mechanism(&request)?;
        if !mechanism.can_load(&request.source) {
            return Err(Error::HostError(format!(
                "loader kind {} rejected the exact source",
                request.kind.symbol()
            )));
        }
        require_native_identity(&request)?;
        let library = mechanism.load(cx, request.source)?;
        let manifest = library.manifest();
        Ok(LoadOutcome { manifest, library })
    }
    fn inspect(
        &self,
        cx: &mut Cx,
        request: &LoadRequest,
    ) -> Result<Option<sim_kernel::LibManifest>> {
        if request.kind == kind(STATIC) {
            let artifact = sim_run_loaders::static_artifact(&request.source)?.ok_or_else(|| {
                Error::HostError("Ubuntu static loader rejected the exact source".into())
            })?;
            return self
                .static_registry
                .realize(&artifact)
                .map(|outcome| Some(outcome.manifest));
        }
        let mechanism = self.mechanism(request)?;
        if request.kind == kind(NATIVE) && mechanism.can_load(&request.source) {
            require_native_identity(request)?;
        }
        mechanism.inspect_manifest(cx, &request.source)
    }
}

fn require_native_identity(request: &LoadRequest) -> Result<()> {
    if request.kind != kind(NATIVE) {
        return Ok(());
    }
    let Some(path) = sim_run_loaders::path_from_source(&request.source)? else {
        return Err(Error::HostError(
            "Ubuntu native loader rejected ELF DSO identity for a non-path source".into(),
        ));
    };
    let header = read_elf_header(&path)?;
    if elf_shared_object(&header) {
        Ok(())
    } else {
        Err(Error::HostError(format!(
            "Ubuntu native loader rejected ELF DSO identity at {}",
            path.display()
        )))
    }
}

fn identity_io(path: &std::path::Path, error: &std::io::Error) -> Error {
    Error::HostError(format!(
        "Ubuntu native loader rejected ELF DSO identity at {}: {error}",
        path.display()
    ))
}

/// `Read::read` may return before the buffer is full. The class in the
/// identification bytes selects the exact header size, and `read_exact`
/// collects that many bytes or refuses a short file.
fn read_elf_header(path: &std::path::Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path).map_err(|error| identity_io(path, &error))?;
    let mut ident = [0u8; 16];
    file.read_exact(&mut ident)
        .map_err(|error| identity_io(path, &error))?;
    let total = match ident[4] {
        1 => 52,
        2 => 64,
        _ => return Ok(ident.to_vec()),
    };
    let mut header = vec![0u8; total];
    header[..16].copy_from_slice(&ident);
    file.read_exact(&mut header[16..])
        .map_err(|error| identity_io(path, &error))?;
    Ok(header)
}

/// Little-endian ELF `ET_DYN` with a complete header. ELF32 is 52 bytes and
/// ELF64 is 64. A `.so` suffix or a matching prefix is not this identity.
fn elf_shared_object(bytes: &[u8]) -> bool {
    if bytes.len() < 52
        || bytes[0] != 0x7f
        || bytes[1] != b'E'
        || bytes[2] != b'L'
        || bytes[3] != b'F'
        || bytes[5] != 1
        || bytes[6] != 1
        || u16::from_le_bytes([bytes[16], bytes[17]]) != 3
    {
        return false;
    }
    match bytes[4] {
        1 => u16::from_le_bytes([bytes[40], bytes[41]]) == 52,
        2 => bytes.len() >= 64 && u16::from_le_bytes([bytes[52], bytes[53]]) == 64,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sim_kernel::testing::bare_cx as cx;
    use sim_kernel::{AbiVersion, Lib, LibManifest, LibSource, LibTarget, Linker, LoadCx, Version};
    struct TestLib;
    impl Lib for TestLib {
        fn manifest(&self) -> LibManifest {
            LibManifest {
                id: Symbol::qualified("test", "ubuntu-static"),
                version: Version("1.0.0".into()),
                abi: AbiVersion { major: 0, minor: 1 },
                target: LibTarget::HostRegistered,
                requires: vec![],
                capabilities: vec![],
                exports: vec![],
            }
        }
        fn load(&self, _: &mut LoadCx, _: &mut Linker<'_>) -> Result<()> {
            Ok(())
        }
    }
    #[test]
    fn advertises_exact_kinds_and_fails_closed() {
        let port = UbuntuLoaderPort::default();
        assert_eq!(
            port.loader_kinds(),
            [NATIVE, WASM, SOURCE, STATIC]
                .into_iter()
                .map(kind)
                .collect::<Vec<_>>()
        );
        let mut cx = cx();
        assert!(
            port.realize(
                &mut cx,
                LoadRequest {
                    kind: kind("invented-v1"),
                    source: sim_run_loaders::static_source(Symbol::qualified("artifact", "x"))
                }
            )
            .is_err()
        );
        assert!(
            port.realize(
                &mut cx,
                LoadRequest {
                    kind: kind(STATIC),
                    source: LibSource::open(
                        Symbol::qualified("loader", "static-artifact"),
                        sim_kernel::Datum::Bytes(vec![])
                    )
                }
            )
            .is_err()
        );
    }
    #[test]
    fn static_libraries_keep_ordinary_manifest_behavior() {
        let port = UbuntuLoaderPort::default();
        let artifact = Symbol::qualified("artifact", "ubuntu-static");
        port.register_static(artifact.clone(), || Box::new(TestLib));
        let mut cx = cx();
        let outcome = port
            .realize(
                &mut cx,
                LoadRequest {
                    kind: kind(STATIC),
                    source: sim_run_loaders::static_source(artifact),
                },
            )
            .unwrap();
        assert_eq!(outcome.manifest, outcome.library.manifest());
    }

    fn elf(class: u8, kind: u8) -> Vec<u8> {
        let size = if class == 1 { 52 } else { 64 };
        let mut bytes = vec![0u8; size];
        bytes[0] = 0x7f;
        bytes[1] = b'E';
        bytes[2] = b'L';
        bytes[3] = b'F';
        bytes[4] = class;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16] = kind;
        let ehsize_at = if class == 1 { 40 } else { 52 };
        bytes[ehsize_at] = u8::try_from(size).expect("header size fits");
        bytes
    }

    fn write_so(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sim-ubuntu-dso-{name}-{}-{}.so",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn native_request(path: &std::path::Path) -> LoadRequest {
        LoadRequest {
            kind: kind(NATIVE),
            source: sim_run_loaders::path_source(path),
        }
    }

    #[test]
    fn native_loader_rejects_a_shared_object_that_is_not_an_elf_dso() {
        let text = write_so("text", b"not an elf shared object");
        let executable = write_so("exec", &elf(2, 2));
        let truncated = write_so("short", &elf(2, 3)[..20]);
        let shared = write_so("dyn", &elf(2, 3));
        let shared32 = write_so("dyn32", &elf(1, 3));
        let port = UbuntuLoaderPort::default();
        let mut cx = cx();
        for path in [&text, &executable, &truncated] {
            for result in [
                port.realize(&mut cx, native_request(path)).map(|_| ()),
                port.inspect(&mut cx, &native_request(path)).map(|_| ()),
            ] {
                let Err(Error::HostError(message)) = result else {
                    panic!("{path:?}: expected ELF DSO identity refusal");
                };
                assert!(
                    message.contains("rejected ELF DSO identity"),
                    "{path:?}: {message}"
                );
            }
        }
        for path in [&shared, &shared32] {
            for result in [
                port.realize(&mut cx, native_request(path)).map(|_| ()),
                port.inspect(&mut cx, &native_request(path)).map(|_| ()),
            ] {
                assert!(
                    matches!(result, Err(Error::CapabilityDenied { .. })),
                    "{path:?}: ELF ET_DYN must pass identity and stop at the capability gate"
                );
            }
        }
        for path in [&text, &executable, &truncated, &shared, &shared32] {
            std::fs::remove_file(path).unwrap();
        }
    }
}

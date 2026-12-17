//! Host bridge: runs the WASI linter module and decodes its result.
//!
//! The protocol is documented in `bindings/ABI.md`: one JSON request on
//! stdin, one JSON `LintResult` on stdout, exit status 0 on success.

use crate::types::{LintOptions, LintReport};
use serde::Serialize;
use std::fmt;

/// Environment variable [`Linter::from_env`] reads.
pub const ENV_MODULE_PATH: &str = "STELLAR_TOML_LINT_WASM";

/// The module could not produce a report. A file with lint errors is not a
/// `LintError`: it is a [`LintReport`] whose `ok` is `false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LintError {
    /// No module path was given and `STELLAR_TOML_LINT_WASM` is unset.
    NoModule,
    /// The module could not be read, compiled or instantiated.
    Module(String),
    /// The guest trapped.
    Trap(String),
    /// The guest exited with a non-zero status.
    Exit { code: i32, stderr: String },
    /// The guest's stdout is not a `LintResult`.
    Protocol(String),
}

impl fmt::Display for LintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LintError::NoModule => write!(f, "no linter module: set {ENV_MODULE_PATH}"),
            LintError::Module(message) => write!(f, "cannot load linter module: {message}"),
            LintError::Trap(message) => write!(f, "linter module trapped: {message}"),
            LintError::Exit { code, stderr } => {
                write!(f, "linter module exited with status {code}: {stderr}")
            }
            LintError::Protocol(message) => {
                write!(f, "linter module output does not match the ABI: {message}")
            }
        }
    }
}

impl std::error::Error for LintError {}

/// Anything that runs one lint request and returns the raw response.
///
/// Implemented by [`WasmtimeTransport`]; implement it yourself to host the
/// module in another runtime, or to return canned responses in tests.
pub trait Transport: Send + Sync {
    fn invoke(&self, request: &[u8]) -> Result<Vec<u8>, LintError>;
}

#[derive(Serialize)]
struct Request<'a> {
    source: &'a str,
    options: &'a LintOptions,
}

/// Builds the stdin JSON for one invocation.
pub fn encode_request(source: &str, options: &LintOptions) -> Vec<u8> {
    // Serializing borrowed strings and string maps cannot fail.
    serde_json::to_vec(&Request { source, options }).expect("request is always serializable")
}

/// Parses the module's stdout into a [`LintReport`].
pub fn decode_response(raw: &[u8]) -> Result<LintReport, LintError> {
    serde_json::from_slice(raw).map_err(|error| LintError::Protocol(error.to_string()))
}

/// Lints `stellar.toml` sources through a [`Transport`].
pub struct Linter {
    transport: Box<dyn Transport>,
}

impl Linter {
    /// Uses a caller-supplied transport.
    pub fn with_transport(transport: impl Transport + 'static) -> Self {
        Linter {
            transport: Box::new(transport),
        }
    }

    /// Compiles the module at `path` with Wasmtime.
    #[cfg(feature = "wasmtime")]
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self, LintError> {
        Ok(Self::with_transport(WasmtimeTransport::from_file(path)?))
    }

    /// Compiles the module named by `STELLAR_TOML_LINT_WASM`.
    #[cfg(feature = "wasmtime")]
    pub fn from_env() -> Result<Self, LintError> {
        match std::env::var_os(ENV_MODULE_PATH) {
            Some(path) if !path.is_empty() => Self::from_file(path),
            _ => Err(LintError::NoModule),
        }
    }

    /// Lints one `stellar.toml` source.
    pub fn lint_str(&self, content: &str, opts: &LintOptions) -> Result<LintReport, LintError> {
        decode_response(&self.transport.invoke(&encode_request(content, opts))?)
    }
}

#[cfg(feature = "wasmtime")]
pub use wasmtime_host::WasmtimeTransport;

#[cfg(feature = "wasmtime")]
mod wasmtime_host {
    use super::{LintError, Transport};
    use wasmtime::{Engine, Linker, Module, Store};
    use wasmtime_wasi::p1::{self, WasiP1Ctx};
    use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
    use wasmtime_wasi::{I32Exit, WasiCtxBuilder};

    /// Largest stdout/stderr the host will buffer from one run.
    const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

    /// Runs the WASI module with Wasmtime.
    ///
    /// The module is compiled once; every [`Transport::invoke`] gets a fresh
    /// store and instance, so calls never share guest memory and the
    /// transport is safe to share between threads.
    pub struct WasmtimeTransport {
        engine: Engine,
        module: Module,
        linker: Linker<WasiP1Ctx>,
    }

    impl WasmtimeTransport {
        /// Compiles a module from its bytes (binary or text format).
        pub fn from_bytes(bytes: &[u8]) -> Result<Self, LintError> {
            let engine = Engine::default();
            let module =
                Module::new(&engine, bytes).map_err(|e| LintError::Module(format!("{e:#}")))?;
            Self::from_parts(engine, module)
        }

        /// Compiles the module at `path`.
        pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self, LintError> {
            let engine = Engine::default();
            let module = Module::from_file(&engine, path.as_ref())
                .map_err(|e| LintError::Module(format!("{e:#}")))?;
            Self::from_parts(engine, module)
        }

        fn from_parts(engine: Engine, module: Module) -> Result<Self, LintError> {
            let mut linker = Linker::new(&engine);
            p1::add_to_linker_sync(&mut linker, |ctx| ctx)
                .map_err(|e| LintError::Module(format!("{e:#}")))?;
            Ok(WasmtimeTransport {
                engine,
                module,
                linker,
            })
        }
    }

    impl Transport for WasmtimeTransport {
        fn invoke(&self, request: &[u8]) -> Result<Vec<u8>, LintError> {
            let stdout = MemoryOutputPipe::new(MAX_OUTPUT_BYTES);
            let stderr = MemoryOutputPipe::new(MAX_OUTPUT_BYTES);
            let wasi = WasiCtxBuilder::new()
                .args(&["stellar-toml-lint"])
                .stdin(MemoryInputPipe::new(request.to_vec()))
                .stdout(stdout.clone())
                .stderr(stderr.clone())
                .build_p1();

            let mut store = Store::new(&self.engine, wasi);
            let instance = self
                .linker
                .instantiate(&mut store, &self.module)
                .map_err(|e| LintError::Module(format!("{e:#}")))?;
            let start = instance
                .get_typed_func::<(), ()>(&mut store, "_start")
                .map_err(|e| LintError::Module(format!("{e:#}")))?;

            let code = match start.call(&mut store, ()) {
                Ok(()) => 0,
                Err(error) => match error.downcast_ref::<I32Exit>() {
                    Some(exit) => exit.0,
                    None => return Err(LintError::Trap(format!("{error:#}"))),
                },
            };
            drop(store);

            if code != 0 {
                return Err(LintError::Exit {
                    code,
                    stderr: String::from_utf8_lossy(&stderr.contents())
                        .trim()
                        .to_string(),
                });
            }
            Ok(stdout.contents().to_vec())
        }
    }
}

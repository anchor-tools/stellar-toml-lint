//! stellar-toml-lint for Rust and Soroban toolchains.
//!
//! Lints a SEP-1 `stellar.toml` inside `cargo test` or a `build.rs` by running
//! the `stellar-toml-lint` WebAssembly module in-process with Wasmtime, so the
//! diagnostics are identical to the Node CLI's.
//!
//! ```no_run
//! # // `Linter::from_file` needs the default `wasmtime` feature.
//! # #[cfg(feature = "wasmtime")]
//! # fn main() -> Result<(), stellar_toml_lint::LintError> {
//! use stellar_toml_lint::{Linter, LintOptions};
//!
//! let linter = Linter::from_file("stellar-toml-lint.wasm")?;
//! let source = std::fs::read_to_string(".well-known/stellar.toml").unwrap();
//! let report = linter.lint_str(&source, &LintOptions {
//!     domain: Some("anchor.example".into()),
//!     ..LintOptions::default()
//! })?;
//! for diagnostic in report.errors() {
//!     eprintln!("{}: {}", diagnostic.rule, diagnostic.message);
//! }
//! assert!(report.ok);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "wasmtime"))]
//! # fn main() {}
//! ```
//!
//! The wire protocol is described in `bindings/ABI.md`. Disable the default
//! `wasmtime` feature to use only the types and the [`Transport`] trait.

mod runner;
mod types;

#[cfg(feature = "wasmtime")]
pub use runner::WasmtimeTransport;
pub use runner::{decode_response, encode_request, LintError, Linter, Transport, ENV_MODULE_PATH};
pub use types::{Diagnostic, Fix, LintOptions, LintReport, Position, RuleCategory, Severity};

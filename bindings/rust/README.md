# stellar-toml-lint for Rust

Validate a SEP-1 `stellar.toml` from `cargo test` or a `build.rs` — handy for Soroban teams who
ship their anchor's info file next to their contracts. The crate runs the `stellar-toml-lint`
WebAssembly module in-process with [Wasmtime](https://wasmtime.dev), so diagnostics are identical
to the Node CLI's.

```toml
[dev-dependencies]
stellar-toml-lint = "0.1"
```

```rust
use stellar_toml_lint::{LintOptions, Linter};

#[test]
fn stellar_toml_is_valid() {
    let linter = Linter::from_env().expect("set STELLAR_TOML_LINT_WASM");
    let source = std::fs::read_to_string("public/.well-known/stellar.toml").unwrap();
    let report = linter
        .lint_str(&source, &LintOptions { strict: Some(true), ..Default::default() })
        .unwrap();
    for diagnostic in report.errors() {
        eprintln!("{} {}: {}", diagnostic.rule, diagnostic.path.as_deref().unwrap_or(""), diagnostic.message);
    }
    assert!(report.ok);
}
```

- `Linter::from_file` / `from_env` compile the module once; `lint_str` gives every call a fresh
  store, so one `Linter` can be shared across threads.
- `Linter::with_transport` accepts any `Transport` — your own runtime, or canned responses in tests.
- Build with `default-features = false` for the serde types alone, without Wasmtime.

The types derive `Serialize`/`Deserialize` with `#[serde(rename_all = "camelCase")]` and mirror
`src/types.ts` (`LintReport` is TypeScript's `LintResult`). The repository's TypeScript suite fails
when they drift (`src/runtime/rustBindingVerifier.ts`). The wire protocol is in
[`bindings/ABI.md`](../ABI.md).

## Development

```bash
cd bindings/rust
cargo test                          # with the Wasmtime host
cargo test --no-default-features    # types and Transport only
```

# Language bindings: the WASI JSON ABI

The Python, Go and Rust bindings in this directory do not reimplement any SEP-1 rules. Each one
hosts the same `stellar-toml-lint` WebAssembly module and talks to it over a small JSON protocol,
so every language gets identical diagnostics from one rule implementation.

| Binding | Directory          | Host runtime                        | Parity verifier                         |
| ------- | ------------------ | ----------------------------------- | --------------------------------------- |
| Python  | `bindings/python/` | [wasmtime-py]                       | `src/runtime/pythonBindingGenerator.ts` |
| Go      | `bindings/go/`     | [wazero] (pure Go, `CGO_ENABLED=0`) | `src/runtime/goBindingVerifier.ts`      |
| Rust    | `bindings/rust/`   | [wasmtime] + `wasmtime-wasi`        | `src/runtime/rustBindingVerifier.ts`    |

## The module

The linter module is a **WASI preview 1 command** (it exports `_start` and imports only
`wasi_snapshot_preview1`). It needs no filesystem preopens, environment variables or sockets.
The bindings take its path (or bytes) from the caller, or from the `STELLAR_TOML_LINT_WASM`
environment variable.

> **Status:** this repository does not build the linter module yet; any WASI command that follows
> the protocol below works with every binding. The bindings' own tests use a small stand-in guest
> (`bindings/go/internal/testguest`, compiled with `GOOS=wasip1`) that speaks the same protocol.

## One invocation

1. The host writes a single UTF-8 JSON **request** to the module's stdin:

   ```json
   { "source": "<stellar.toml contents>", "options": { "domain": "example.com", "strict": true } }
   ```

   `options` is a `LintOptions` object and may be omitted.

2. The module runs `_start`, lints `source`, and writes one UTF-8 JSON `LintResult` to stdout.

3. Exit status `0` means stdout holds a `LintResult` — **including** results whose `ok` is
   `false`. A lint failure is data, not a process failure. Any non-zero exit is a host-level error
   (malformed request, trap); stderr carries the message, and bindings raise it as an error.

## Types

The JSON keys and enum strings are exactly those of `src/types.ts`; the parity verifiers fail the
TypeScript test suite as soon as a binding drifts. `src/runtime/bindingContract.ts` derives the
contract from the TypeScript source.

| TypeScript     | Python         | Go             | Rust           |
| -------------- | -------------- | -------------- | -------------- |
| `Severity`     | `Severity`     | `Severity`     | `Severity`     |
| `RuleCategory` | `RuleCategory` | `RuleCategory` | `RuleCategory` |
| `Position`     | `Position`     | `Position`     | `Position`     |
| `Fix`          | `Fix`          | `Fix`          | `Fix`          |
| `Diagnostic`   | `Diagnostic`   | `Diagnostic`   | `Diagnostic`   |
| `LintOptions`  | `LintOptions`  | `LintOptions`  | `LintOptions`  |
| `LintResult`   | `LintResult`   | `LintResult`   | `LintReport`   |

`LintOptions` crosses the boundary without `checkNetwork`, `followLinks`, `tls` and
`semanticRules`: the sandbox has no sockets, and plugin rules are JavaScript functions. Run the
Node CLI when you need network checks.

`bindings/testdata/abi-sample.json` is a golden request/result pair that every binding's own test
suite decodes and re-encodes, and that the Vitest suite validates against the contract.

[wasmtime-py]: https://github.com/bytecodealliance/wasmtime-py
[wazero]: https://wazero.io
[wasmtime]: https://wasmtime.dev

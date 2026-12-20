# stellar-toml-lint for Go

Lint SEP-1 `stellar.toml` files in-process from Go services (Horizon tooling, anchors, custody
daemons) without shelling out to Node.js. The package hosts the `stellar-toml-lint` WebAssembly
module with [wazero](https://wazero.io), a pure-Go runtime: it builds with `CGO_ENABLED=0`, and
its only dependency is wazero.

```bash
go get github.com/anchor-tools/stellar-toml-lint/bindings/go
```

```go
import stellartomllint "github.com/anchor-tools/stellar-toml-lint/bindings/go"

linter, err := stellartomllint.NewFromFile(ctx, "stellar-toml-lint.wasm")
if err != nil {
	return err
}
defer linter.Close(ctx)

result, err := linter.Lint(ctx, source, &stellartomllint.LintOptions{Domain: "anchor.example"})
if err != nil {
	return err // the module failed; lint findings are in result, not err
}
for _, d := range result.Errors() {
	log.Printf("%s %s: %s", d.Severity, d.Rule, d.Message)
}
```

- **Compile once, share everywhere.** `New` compiles the module; `Lint` is safe to call from many
  goroutines, each call running in a fresh instance with its own memory. Pass
  `WithCompilationCache(wazero.NewCompilationCacheWithDir(dir))` to keep compiled code across
  restarts.
- **Cancellation.** `Lint` stops the guest when `ctx` is cancelled or its deadline passes.
- **Limits.** `WithMemoryLimitPages` caps guest memory.

The struct tags mirror `src/types.ts`; the repository's TypeScript suite fails when they drift
(`src/runtime/goBindingVerifier.ts`). The wire protocol is in [`bindings/ABI.md`](../ABI.md).

## Development

```bash
cd bindings/go
CGO_ENABLED=0 go test ./...
```

The tests compile `internal/testguest` with `GOOS=wasip1 GOARCH=wasm` and run it with wazero, so
they exercise a real WASI module rather than a mock.

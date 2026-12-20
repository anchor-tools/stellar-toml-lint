# stellar-toml-lint for Python

Lint a SEP-1 `stellar.toml` from Python — Django, FastAPI, Polaris anchors, pytest suites — without
installing Node.js. The package runs the `stellar-toml-lint` WebAssembly module in-process with
[Wasmtime](https://github.com/bytecodealliance/wasmtime-py), so every diagnostic is identical to the
Node CLI's.

```bash
pip install stellar-toml-lint
export STELLAR_TOML_LINT_WASM=/opt/stellar-toml-lint.wasm
```

```python
from stellar_toml_lint import lint_toml, Severity

result = lint_toml(open("static/.well-known/stellar.toml").read(), domain="anchor.example")
for diagnostic in result.diagnostics:
    print(diagnostic.severity.value, diagnostic.rule, diagnostic.message)
assert result.ok
```

Reuse one `Linter` to compile the module once:

```python
from stellar_toml_lint import Linter, LintOptions

linter = Linter(module_path="stellar-toml-lint.wasm")
result = linter.lint(source, LintOptions(strict=True, rules={"general/version": "off"}))
```

`Linter(transport=...)` accepts any object with `invoke(request: bytes) -> bytes`, which is how the
tests run without a module. The wire format is described in [`bindings/ABI.md`](../ABI.md).

The types (`Severity`, `RuleCategory`, `Position`, `Fix`, `Diagnostic`, `LintOptions`,
`LintResult`) mirror `src/types.ts`. The repository's TypeScript suite fails when they drift
(`src/runtime/pythonBindingGenerator.ts`).

## Development

```bash
cd bindings/python
pip install -e '.[test]'
pytest
```

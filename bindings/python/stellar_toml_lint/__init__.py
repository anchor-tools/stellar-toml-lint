"""stellar-toml-lint for Python.

Runs the stellar-toml-lint WebAssembly module in-process with Wasmtime, so a
Python anchor backend can lint its ``stellar.toml`` without Node.js::

    from stellar_toml_lint import lint_toml

    result = lint_toml(source, domain="example.com", module_path="stellar-toml-lint.wasm")
    assert result.ok, [d.message for d in result.errors]
"""

from .runner import (
    ENV_MODULE_PATH,
    Linter,
    LintError,
    Transport,
    WasmtimeTransport,
    decode_response,
    encode_request,
    lint_toml,
)
from .types import Diagnostic, Fix, LintOptions, LintResult, Position, RuleCategory, Severity

__version__ = "0.1.0"

__all__ = [
    "ENV_MODULE_PATH",
    "Diagnostic",
    "Fix",
    "LintError",
    "LintOptions",
    "LintResult",
    "Linter",
    "Position",
    "RuleCategory",
    "Severity",
    "Transport",
    "WasmtimeTransport",
    "decode_response",
    "encode_request",
    "lint_toml",
]

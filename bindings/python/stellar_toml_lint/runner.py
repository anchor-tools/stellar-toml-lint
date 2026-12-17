"""Host bridge: runs the stellar-toml-lint WASI module and decodes its result.

The protocol is documented in ``bindings/ABI.md``: one JSON request on stdin,
one JSON ``LintResult`` on stdout, exit status 0 on success.

The bridge is split behind :class:`Transport` so tests (and hosts with their
own WebAssembly runtime) can swap the Wasmtime execution for anything that
turns request bytes into response bytes.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Protocol, Union

from .types import LintOptions, LintResult

__all__ = [
    "LintError",
    "Transport",
    "WasmtimeTransport",
    "Linter",
    "lint_toml",
    "ENV_MODULE_PATH",
]

#: Environment variable consulted when no module path is given.
ENV_MODULE_PATH = "STELLAR_TOML_LINT_WASM"


class LintError(RuntimeError):
    """The module could not produce a result (not: the file has errors)."""


class Transport(Protocol):
    """Anything that runs one lint request and returns the raw response."""

    def invoke(self, request: bytes) -> bytes:
        """Send one JSON request, return the module's stdout bytes."""
        ...


class WasmtimeTransport:
    """Runs the WASI module with Wasmtime.

    The engine and compiled module are created once and cached; each
    :meth:`invoke` gets a fresh store and instance, so calls never share guest
    memory and the transport is safe to use from multiple threads.
    """

    def __init__(self, module_path: Union[str, "os.PathLike[str]"], fuel: Optional[int] = None):
        self._module_path = Path(module_path)
        self._fuel = fuel
        self._lock = threading.Lock()
        self._compiled: Optional[Any] = None

    def _load(self) -> Any:
        with self._lock:
            if self._compiled is None:
                try:
                    import wasmtime
                except ImportError as error:  # pragma: no cover - depends on install
                    raise LintError(
                        "wasmtime is not installed; run `pip install wasmtime`"
                    ) from error
                if not self._module_path.is_file():
                    raise LintError(f"WASM module not found: {self._module_path}")
                config = wasmtime.Config()
                if self._fuel is not None:
                    config.consume_fuel = True
                engine = wasmtime.Engine(config)
                module = wasmtime.Module.from_file(engine, str(self._module_path))
                self._compiled = (wasmtime, engine, module)
            return self._compiled

    def invoke(self, request: bytes) -> bytes:
        wasmtime, engine, module = self._load()
        with tempfile.TemporaryDirectory(prefix="stellar-toml-lint-") as scratch:
            stdin = Path(scratch, "stdin.json")
            stdout = Path(scratch, "stdout.json")
            stderr = Path(scratch, "stderr.txt")
            stdin.write_bytes(request)

            wasi = wasmtime.WasiConfig()
            wasi.argv = ["stellar-toml-lint"]
            wasi.stdin_file = str(stdin)
            wasi.stdout_file = str(stdout)
            wasi.stderr_file = str(stderr)

            store = wasmtime.Store(engine)
            if self._fuel is not None:
                store.set_fuel(self._fuel)
            store.set_wasi(wasi)
            linker = wasmtime.Linker(engine)
            linker.define_wasi()
            instance = linker.instantiate(store, module)
            start = instance.exports(store)["_start"]

            code = 0
            try:
                start(store)
            except wasmtime.ExitTrap as exit_trap:
                code = exit_trap.code
            except wasmtime.Trap as trap:
                raise LintError(f"linter module trapped: {trap}") from trap

            if code != 0:
                detail = stderr.read_text(encoding="utf-8", errors="replace").strip()
                raise LintError(f"linter module exited with status {code}: {detail}")
            return stdout.read_bytes()


def encode_request(source: str, options: Optional[LintOptions] = None) -> bytes:
    """Builds the stdin JSON for one invocation."""
    payload: Dict[str, Any] = {"source": source}
    if options is not None:
        payload["options"] = options.to_dict()
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def decode_response(raw: bytes) -> LintResult:
    """Parses the module's stdout into a :class:`LintResult`."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise LintError(f"linter module wrote invalid JSON: {error}") from error
    if not isinstance(data, dict):
        raise LintError("linter module output is not a JSON object")
    try:
        return LintResult.from_dict(data)
    except (KeyError, TypeError, ValueError) as error:
        raise LintError(f"linter module output does not match the ABI: {error}") from error


class Linter:
    """Lints ``stellar.toml`` sources through a :class:`Transport`.

    >>> linter = Linter(module_path="stellar-toml-lint.wasm")  # doctest: +SKIP
    >>> linter.lint(open("stellar.toml").read()).ok            # doctest: +SKIP
    True
    """

    def __init__(
        self,
        transport: Optional[Transport] = None,
        *,
        module_path: Union[str, "os.PathLike[str]", None] = None,
    ):
        if transport is None:
            path = module_path if module_path is not None else os.environ.get(ENV_MODULE_PATH)
            if path is None:
                raise LintError(
                    f"no linter module: pass module_path= or set {ENV_MODULE_PATH}"
                )
            transport = WasmtimeTransport(path)
        self._transport = transport

    def lint(self, source: str, options: Optional[LintOptions] = None) -> LintResult:
        return decode_response(self._transport.invoke(encode_request(source, options)))


def lint_toml(
    source: str,
    *,
    domain: Optional[str] = None,
    strict: Optional[bool] = None,
    rules: Optional[Dict[str, str]] = None,
    module_path: Union[str, "os.PathLike[str]", None] = None,
    transport: Optional[Transport] = None,
) -> LintResult:
    """One-shot convenience wrapper around :class:`Linter`."""
    options = LintOptions(domain=domain, strict=strict, rules=rules)
    return Linter(transport, module_path=module_path).lint(source, options)

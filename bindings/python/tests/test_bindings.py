import json
import os
from pathlib import Path

import pytest

from stellar_toml_lint import (
    Diagnostic,
    LintError,
    Linter,
    LintOptions,
    LintResult,
    RuleCategory,
    Severity,
    decode_response,
    encode_request,
    lint_toml,
)

SAMPLE = json.loads(
    (Path(__file__).resolve().parents[2] / "testdata" / "abi-sample.json").read_text("utf-8")
)


class FakeTransport:
    """Records the request and answers with a canned response."""

    def __init__(self, response: bytes):
        self.response = response
        self.requests = []

    def invoke(self, request: bytes) -> bytes:
        self.requests.append(json.loads(request))
        return self.response


def test_result_round_trips_the_golden_sample():
    result = LintResult.from_dict(SAMPLE["result"])
    assert result.to_dict() == SAMPLE["result"]
    assert result.ok is False
    assert result.counts[Severity.ERROR] == 1
    first = result.diagnostics[0]
    assert first.category is RuleCategory.DOCUMENTATION
    assert first.position is not None and first.position.column == 11
    assert first.help_uri is not None and first.help_uri.startswith("https://")
    assert first.fix is not None and first.fix.value == "https://example.com"
    assert [d.rule for d in result.errors] == ["documentation/org-url-domain"]


def test_options_round_trip_the_golden_request():
    options = LintOptions.from_dict(SAMPLE["request"]["options"])
    assert options.to_dict() == SAMPLE["request"]["options"]
    assert encode_request(SAMPLE["request"]["source"], options) == json.dumps(
        SAMPLE["request"], separators=(",", ":")
    ).encode()


def test_options_reject_unknown_severity():
    with pytest.raises(ValueError, match="not a severity"):
        LintOptions(rules={"general/version": "fatal"}).to_dict()


def test_enum_values_are_the_wire_strings():
    assert [s.value for s in Severity] == ["error", "warning", "info"]
    assert RuleCategory("sep12") is RuleCategory.SEP12


def test_diagnostic_requires_rule():
    with pytest.raises(ValueError, match="'rule'"):
        Diagnostic.from_dict({"severity": "error", "category": "file", "message": "x"})


def test_linter_sends_request_and_decodes_result():
    transport = FakeTransport(json.dumps(SAMPLE["result"]).encode())
    result = lint_toml(
        "VERSION = \"2.7.0\"\n", domain="example.com", strict=True, transport=transport
    )
    assert transport.requests == [
        {"source": "VERSION = \"2.7.0\"\n", "options": {"domain": "example.com", "strict": True}}
    ]
    assert result == LintResult.from_dict(SAMPLE["result"])


@pytest.mark.parametrize(
    "raw, message",
    [
        (b"\xff", "invalid JSON"),
        (b"[]", "not a JSON object"),
        (b'{"ok": true}', "does not match the ABI"),
    ],
)
def test_decode_response_rejects_bad_output(raw, message):
    with pytest.raises(LintError, match=message):
        decode_response(raw)


def test_linter_without_module_is_a_clear_error(monkeypatch):
    monkeypatch.delenv("STELLAR_TOML_LINT_WASM", raising=False)
    with pytest.raises(LintError, match="STELLAR_TOML_LINT_WASM"):
        Linter()


@pytest.mark.skipif(
    not os.environ.get("STELLAR_TOML_LINT_WASM"),
    reason="set STELLAR_TOML_LINT_WASM to a linter module to run the Wasmtime test",
)
def test_wasmtime_transport_runs_the_module():
    pytest.importorskip("wasmtime")
    result = Linter().lint("VERSION = \"2.7.0\"\n", LintOptions(domain="example.com"))
    assert isinstance(result.ok, bool)
    assert set(result.counts) == set(Severity)

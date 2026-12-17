"""Typed mirror of the stellar-toml-lint JSON ABI.

Every class here corresponds to a type in ``src/types.ts``. Python attribute
names are the snake_case form of the camelCase JSON key (``help_uri`` is
serialized as ``helpUri``). A field is optional on the wire exactly when it has
a default here.

The TypeScript test suite parses this file and fails when a field, an
optionality or an enum value drifts from ``src/types.ts``; see
``src/runtime/pythonBindingGenerator.ts``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional

__all__ = [
    "Severity",
    "RuleCategory",
    "Position",
    "Fix",
    "Diagnostic",
    "LintOptions",
    "LintResult",
]


class Severity(str, Enum):
    """How much a violation matters. Only ``error`` affects ``ok`` by default."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class RuleCategory(str, Enum):
    """Which part of SEP-1 a rule covers."""

    FILE = "file"
    GENERAL = "general"
    DOCUMENTATION = "documentation"
    PRINCIPALS = "principals"
    CURRENCIES = "currencies"
    VALIDATORS = "validators"
    NETWORK = "network"
    SECURITY = "security"
    POLICY = "policy"
    SEP12 = "sep12"
    GITOPS = "gitops"


def _require(data: Mapping[str, Any], key: str, owner: str) -> Any:
    if key not in data:
        raise ValueError(f"{owner} JSON is missing required key {key!r}")
    return data[key]


@dataclass(frozen=True)
class Position:
    """A 1-based position in the source file."""

    line: int
    column: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Position":
        return cls(
            line=int(_require(data, "line", "Position")),
            column=int(_require(data, "column", "Position")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {"line": self.line, "column": self.column}


@dataclass(frozen=True)
class Fix:
    """A mechanically safe replacement for a diagnostic's offending value."""

    value: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Fix":
        return cls(value=str(_require(data, "value", "Fix")))

    def to_dict(self) -> Dict[str, Any]:
        return {"value": self.value}


@dataclass(frozen=True)
class Diagnostic:
    """One rule violation at one place in the file."""

    rule: str
    severity: Severity
    category: RuleCategory
    message: str
    path: Optional[str] = None
    position: Optional[Position] = None
    help_uri: Optional[str] = None
    suggestion: Optional[str] = None
    fix: Optional[Fix] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Diagnostic":
        position = data.get("position")
        fix = data.get("fix")
        return cls(
            rule=str(_require(data, "rule", "Diagnostic")),
            severity=Severity(_require(data, "severity", "Diagnostic")),
            category=RuleCategory(_require(data, "category", "Diagnostic")),
            message=str(_require(data, "message", "Diagnostic")),
            path=data.get("path"),
            position=None if position is None else Position.from_dict(position),
            help_uri=data.get("helpUri"),
            suggestion=data.get("suggestion"),
            fix=None if fix is None else Fix.from_dict(fix),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity.value,
            "category": self.category.value,
            "message": self.message,
        }
        if self.path is not None:
            out["path"] = self.path
        if self.position is not None:
            out["position"] = self.position.to_dict()
        if self.help_uri is not None:
            out["helpUri"] = self.help_uri
        if self.suggestion is not None:
            out["suggestion"] = self.suggestion
        if self.fix is not None:
            out["fix"] = self.fix.to_dict()
        return out


@dataclass(frozen=True)
class LintOptions:
    """Options that cross the WASI boundary.

    ``rules`` maps a rule id to a :class:`Severity` value or ``"off"``.
    Network checks are not available in the sandbox; use the Node CLI for them.
    """

    domain: Optional[str] = None
    rules: Optional[Dict[str, str]] = None
    strict: Optional[bool] = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LintOptions":
        rules = data.get("rules")
        return cls(
            domain=data.get("domain"),
            rules=None if rules is None else {str(k): str(v) for k, v in rules.items()},
            strict=data.get("strict"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        if self.domain is not None:
            out["domain"] = self.domain
        if self.rules is not None:
            for rule, setting in self.rules.items():
                if setting != "off" and setting not in Severity._value2member_map_:
                    raise ValueError(f"rule {rule!r}: {setting!r} is not a severity or 'off'")
            out["rules"] = dict(self.rules)
        if self.strict is not None:
            out["strict"] = self.strict
        return out


@dataclass(frozen=True)
class LintResult:
    """The outcome of one lint run."""

    diagnostics: List[Diagnostic]
    ok: bool
    counts: Dict[Severity, int]
    parsed: Optional[Dict[str, Any]] = field(default=None, compare=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LintResult":
        counts = _require(data, "counts", "LintResult")
        return cls(
            diagnostics=[
                Diagnostic.from_dict(item) for item in _require(data, "diagnostics", "LintResult")
            ],
            ok=bool(_require(data, "ok", "LintResult")),
            counts={Severity(key): int(value) for key, value in counts.items()},
            parsed=data.get("parsed"),
        )

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "diagnostics": [item.to_dict() for item in self.diagnostics],
            "ok": self.ok,
            "counts": {severity.value: count for severity, count in self.counts.items()},
        }
        if self.parsed is not None:
            out["parsed"] = self.parsed
        return out

    @property
    def errors(self) -> List[Diagnostic]:
        """Diagnostics with :attr:`Severity.ERROR`."""
        return [item for item in self.diagnostics if item.severity is Severity.ERROR]

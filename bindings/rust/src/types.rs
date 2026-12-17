//! Types mirroring the stellar-toml-lint JSON ABI (`src/types.ts`).
//!
//! A field is optional on the wire exactly when it is an `Option`. The
//! repository's TypeScript suite parses this file and fails when a serde name
//! or an enum value drifts from `src/types.ts`
//! (`src/runtime/rustBindingVerifier.ts`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How much a violation matters. Only `Error` affects `ok` by default.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// Which part of SEP-1 a rule covers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RuleCategory {
    File,
    General,
    Documentation,
    Principals,
    Currencies,
    Validators,
    Network,
    Security,
    Policy,
    Sep12,
    Gitops,
}

/// A 1-based position in the source file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Position {
    pub line: u32,
    pub column: u32,
}

/// A mechanically safe replacement for a diagnostic's offending value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Fix {
    pub value: String,
}

/// One rule violation at one place in the file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Diagnostic {
    pub rule: String,
    pub severity: Severity,
    pub category: RuleCategory,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<Position>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<Fix>,
}

/// Options that cross the WASI boundary.
///
/// `rules` maps a rule id to a [`Severity`] string or `"off"`. Network checks
/// are not available inside the sandbox; use the Node CLI for them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LintOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

/// The outcome of one lint run (`LintResult` in TypeScript).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LintReport {
    pub diagnostics: Vec<Diagnostic>,
    pub ok: bool,
    pub counts: BTreeMap<Severity, u32>,
    /// The parsed document, or `None` when the file could not be parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parsed: Option<serde_json::Value>,
}

impl LintReport {
    /// Diagnostics with [`Severity::Error`].
    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
    }
}

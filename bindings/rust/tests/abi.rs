use std::sync::Mutex;

use serde_json::Value;
use stellar_toml_lint::{
    decode_response, encode_request, LintError, LintOptions, LintReport, Linter, RuleCategory,
    Severity, Transport,
};

const SAMPLE: &str = include_str!("../../testdata/abi-sample.json");

fn sample() -> Value {
    serde_json::from_str(SAMPLE).unwrap()
}

struct FakeTransport {
    response: Result<Vec<u8>, LintError>,
    requests: Mutex<Vec<Value>>,
}

impl Transport for FakeTransport {
    fn invoke(&self, request: &[u8]) -> Result<Vec<u8>, LintError> {
        self.requests
            .lock()
            .unwrap()
            .push(serde_json::from_slice(request).unwrap());
        self.response.clone()
    }
}

#[test]
fn report_round_trips_the_golden_sample() {
    let expected = sample()["result"].clone();
    let report: LintReport = serde_json::from_value(expected.clone()).unwrap();

    assert!(!report.ok);
    assert_eq!(report.counts[&Severity::Error], 1);
    assert_eq!(report.errors().count(), 1);
    let first = &report.diagnostics[0];
    assert_eq!(first.category, RuleCategory::Documentation);
    assert_eq!(first.position.as_ref().unwrap().column, 11);
    assert!(first.help_uri.as_deref().unwrap().starts_with("https://"));
    assert_eq!(first.fix.as_ref().unwrap().value, "https://example.com");

    assert_eq!(serde_json::to_value(&report).unwrap(), expected);
}

#[test]
fn options_round_trip_the_golden_request() {
    let request = sample()["request"].clone();
    let options: LintOptions = serde_json::from_value(request["options"].clone()).unwrap();
    assert_eq!(options.domain.as_deref(), Some("example.com"));
    assert_eq!(options.strict, Some(true));

    let encoded: Value = serde_json::from_slice(&encode_request(
        request["source"].as_str().unwrap(),
        &options,
    ))
    .unwrap();
    assert_eq!(encoded, request);
}

#[test]
fn enums_use_the_wire_strings() {
    assert_eq!(serde_json::to_value(Severity::Warning).unwrap(), "warning");
    assert_eq!(serde_json::to_value(RuleCategory::Sep12).unwrap(), "sep12");
    assert!(serde_json::from_value::<Severity>(Value::from("fatal")).is_err());
}

#[test]
fn default_options_serialize_to_an_empty_object() {
    let encoded: Value =
        serde_json::from_slice(&encode_request("", &LintOptions::default())).unwrap();
    assert_eq!(encoded["options"], serde_json::json!({}));
}

#[test]
fn linter_sends_the_request_and_decodes_the_report() {
    let transport = FakeTransport {
        response: Ok(serde_json::to_vec(&sample()["result"]).unwrap()),
        requests: Mutex::new(Vec::new()),
    };
    let linter = Linter::with_transport(transport);
    let options = LintOptions {
        domain: Some("example.com".into()),
        ..LintOptions::default()
    };
    let report = linter.lint_str("VERSION = \"2.7.0\"\n", &options).unwrap();
    assert!(!report.ok);
}

#[test]
fn bad_output_is_a_protocol_error() {
    for raw in [&b"not json"[..], &br#"{"ok": true}"#[..]] {
        assert!(matches!(decode_response(raw), Err(LintError::Protocol(_))));
    }
}

#[test]
fn transport_errors_propagate() {
    let linter = Linter::with_transport(FakeTransport {
        response: Err(LintError::Exit {
            code: 3,
            stderr: "refused".into(),
        }),
        requests: Mutex::new(Vec::new()),
    });
    let error = linter.lint_str("", &LintOptions::default()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "linter module exited with status 3: refused"
    );
}

#[cfg(feature = "wasmtime")]
#[test]
fn wasmtime_transport_runs_the_module_when_available() {
    let Some(path) = std::env::var_os(stellar_toml_lint::ENV_MODULE_PATH) else {
        eprintln!("skipped: set STELLAR_TOML_LINT_WASM to run the Wasmtime test");
        return;
    };
    let linter = Linter::from_file(path).unwrap();
    let report = linter
        .lint_str("VERSION = \"2.7.0\"\n", &LintOptions::default())
        .unwrap();
    assert_eq!(report.counts.len(), 3);
}

#[cfg(feature = "wasmtime")]
#[test]
fn missing_module_is_a_module_error() {
    let error = Linter::from_file("/nonexistent/stellar-toml-lint.wasm")
        .err()
        .unwrap();
    assert!(matches!(error, LintError::Module(_)));
}

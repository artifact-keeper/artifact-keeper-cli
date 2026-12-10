//! E2E tests for `ak doctor`.
//!
//! Requires the E2E backend: ./tests/start-backend.sh

mod common;

use predicates::prelude::*;

/// The backend under test is the pinned version or the previous minor, and ak
/// should treat that as supported. A newer server is not a failure of this
/// branch's change: report it but do not fail the test on the "upgrade ak" hint.
#[test]
#[ignore = "requires E2E backend"]
fn doctor_reports_supported_server_version() {
    let env = common::TestEnv::setup();

    let assert = env.ak_cmd().arg("doctor").assert().success();
    let out = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        out.contains(&format!("server version {}", common::server_version())),
        "{out}"
    );
    assert!(!out.contains("unsupported"), "{out}");
}

#[test]
#[ignore = "requires E2E backend"]
fn doctor_reports_as_json_and_passes_on_a_working_instance() {
    let env = common::TestEnv::setup();
    let output = env.ak_cmd().arg("doctor").output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["failures"], 0, "{report}");
}

//! End-to-end tests of the `altanix` binary. They never touch the network:
//! the model is either disabled (`--llm-provider none`) or mocked (`--mock`).

use assert_cmd::Command;
use predicates::prelude::*;
use std::path::Path;

const DEMO_DIFF: &str = include_str!("../examples/demo-repo/PR_WALKTHROUGH.diff");

fn altanix(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("altanix").expect("binary built by cargo");
    cmd.current_dir(dir)
        .env("ALTANIX_CACHE_DIR", dir.join("cache"))
        .env_remove("GEMINI_API_KEY")
        .env_remove("LLM_BASE_URL")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_OUTPUT")
        .env_remove("GITHUB_STEP_SUMMARY")
        .env_remove("GITHUB_REPOSITORY")
        .env_remove("GITHUB_TOKEN");
    cmd
}

fn write_demo_diff(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("change.diff");
    std::fs::write(&path, DEMO_DIFF).unwrap();
    path
}

#[test]
fn prints_version_and_help() {
    let dir = tempfile::tempdir().unwrap();
    altanix(dir.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("altanix "));
    altanix(dir.path()).arg("--help").assert().success().stdout(
        predicate::str::contains("scan")
            .and(predicate::str::contains("review-pr"))
            .and(predicate::str::contains("mcp")),
    );
    altanix(dir.path())
        .args(["scan", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--fail-on").and(predicate::str::contains("--sarif-output")),
        );
}

#[test]
fn static_only_scan_writes_reports_and_enforces_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let diff = write_demo_diff(dir.path());
    let assert = altanix(dir.path())
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--llm-provider",
            "none",
            "--output",
            "out/review.json",
            "--html-output",
            "out/review.html",
            "--sarif-output",
            "out/review.sarif",
            "--fail-on",
            "medium",
            "--no-publish",
        ])
        .assert();
    let output = assert.get_output().clone();
    let review: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("out/review.json")).unwrap())
            .unwrap();
    let findings = review["inline_comments"].as_array().unwrap();
    assert!(
        !findings.is_empty(),
        "the demo diff must produce deterministic findings: {review}"
    );
    assert!(
        findings.iter().all(|f| f["source"] != "llm"),
        "no model was configured, so no finding may claim an LLM source"
    );
    assert!(
        review["pr_summary"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("no model configured")),
        "the degraded mode must be announced"
    );
    assert_eq!(
        output.status.code(),
        Some(1),
        "MEDIUM or worse findings must fail the gate"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Altanix"),
        "console summary expected, got: {stdout}"
    );

    let html = std::fs::read_to_string(dir.path().join("out/review.html")).unwrap();
    assert!(html.contains("<!DOCTYPE html>") && !html.contains("cdn."));
    let sarif: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("out/review.sarif")).unwrap(),
    )
    .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().unwrap().len(),
        findings.len()
    );
}

#[test]
fn mock_model_scan_streams_json_and_passes_with_relaxed_gate() {
    let dir = tempfile::tempdir().unwrap();
    let diff = write_demo_diff(dir.path());
    let output = altanix(dir.path())
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--mock",
            "--json",
            "--fail-on",
            "none",
            "--no-publish",
            "--quiet",
        ])
        .assert()
        .success()
        .get_output()
        .clone();
    let review: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be the JSON review");
    assert!(
        review["pr_summary"]["engines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "mock")
    );
    assert!(
        review["pr_summary"]["engines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e == "static-analysis")
    );
    assert!(
        !review["pr_summary"]["walkthrough"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    for finding in review["inline_comments"].as_array().unwrap() {
        assert!(
            finding["start_line"].as_u64().unwrap() >= 1,
            "every finding is anchored"
        );
    }
}

#[test]
fn empty_diff_is_not_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let diff = dir.path().join("empty.diff");
    std::fs::write(&diff, "").unwrap();
    altanix(dir.path())
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--llm-provider",
            "none",
            "--no-publish",
            "--output",
            "out/r.json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("No changes to review"));
}

#[test]
fn invalid_severity_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    let diff = write_demo_diff(dir.path());
    altanix(dir.path())
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--llm-provider",
            "none",
            "--fail-on",
            "sometimes",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("not a severity"));
}

#[test]
fn config_file_is_honoured_and_init_writes_templates() {
    let dir = tempfile::tempdir().unwrap();
    altanix(dir.path())
        .args(["init", "--workflow"])
        .assert()
        .success();
    assert!(dir.path().join(".altanix.yml").exists());
    assert!(dir.path().join(".github/workflows/altanix.yml").exists());
    // Second run must not clobber the files.
    altanix(dir.path())
        .args(["init"])
        .assert()
        .success()
        .stdout(predicate::str::contains("already exists"));

    // A config that ignores the whole demo diff yields zero findings and a skip list.
    std::fs::write(
        dir.path().join(".altanix.yml"),
        "fail_on: none\nignore:\n  - \"src/**\"\n  - \"migrations/**\"\nllm:\n  provider: none\n",
    )
    .unwrap();
    let diff = write_demo_diff(dir.path());
    let output = altanix(dir.path())
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--json",
            "--quiet",
            "--no-publish",
            "--output",
            "out/r.json",
        ])
        .assert()
        .success()
        .get_output()
        .clone();
    let review: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(review["inline_comments"].as_array().unwrap().is_empty());
    assert!(
        review["pr_summary"]["skipped_files"]
            .as_array()
            .unwrap()
            .len()
            >= 3,
        "{review}"
    );
}

#[test]
fn format_diff_and_analyzers_work_outside_a_git_repository() {
    let dir = tempfile::tempdir().unwrap();
    let diff = write_demo_diff(dir.path());
    altanix(dir.path())
        .args(["ai-guard", "--diff-file", diff.to_str().unwrap()])
        .assert()
        .stdout(predicate::str::contains("\"findings\""));
}

#[test]
fn empty_environment_values_are_treated_as_unset() {
    let dir = tempfile::tempdir().unwrap();
    let diff = write_demo_diff(dir.path());
    let output = altanix(dir.path())
        .env("ALTANIX_MIN_CONFIDENCE", "")
        .env("ALTANIX_LANGUAGE", "")
        .env("ALTANIX_FAIL_ON", "")
        .env("GEMINI_API_KEY", "")
        .env("LLM_BASE_URL", "")
        .env("ALTANIX_MODEL", "")
        .args([
            "scan",
            "--diff-file",
            diff.to_str().unwrap(),
            "--json",
            "--quiet",
            "--no-publish",
            "--output",
            "out/r.json",
        ])
        .assert()
        .success()
        .get_output()
        .clone();
    let review: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        review["pr_summary"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("no model configured"))
    );
}

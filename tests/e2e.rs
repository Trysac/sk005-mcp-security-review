use std::process::Command;

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_mcp-security-review"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn poisoned_tool_gives_r01() {
    let (code, out, _) = run(&["tools", "testdata/poisoned-tool.json"]);
    assert_eq!(code, 1);
    assert!(out.contains("SK005-R01"));
}

#[test]
fn http_remote_gives_r02_but_not_localhost() {
    let (code, out, _) = run(&["config", "testdata/http-remote.json"]);
    assert_eq!(code, 1);
    assert!(out.contains("SK005-R02"));
    assert!(out.contains("mcp.example.com"));
    assert!(!out.contains("local-dev"));
}

#[test]
fn static_token_gives_r03_and_is_masked() {
    let (code, out, _) = run(&["config", "testdata/static-token.json", "--format", "json"]);
    assert_eq!(code, 1);
    assert!(out.contains("SK005-R03"));
    assert!(out.contains("tk_l****"));
    assert!(!out.contains("xxxxxxxxxxxxxxxxxxxx"));
}

#[test]
fn npx_latest_gives_r04_for_unpinned_only() {
    let (_, out, _) = run(&["config", "testdata/npx-latest.json"]);
    assert!(out.contains("SK005-R04"));
    assert!(out.contains("files-server"));
    assert!(out.contains("search-mcp@latest"));
    assert!(!out.contains("notes-server"));
}

#[test]
fn fetch_any_url_gives_r05() {
    let (code, out, _) = run(&["code", "testdata/fetch-any-url"]);
    assert_eq!(code, 1);
    assert!(out.contains("SK005-R05"));
}

#[test]
fn wide_scope_gives_r06() {
    let (_, out, _) = run(&["config", "testdata/wide-scope.json"]);
    assert!(out.contains("SK005-R06"));
}

#[test]
fn deputy_code_gives_r07() {
    let (_, out, _) = run(&["code", "testdata/deputy-code"]);
    assert!(out.contains("SK005-R07"));
}

#[test]
fn shadow_names_gives_r08() {
    let (code, out, _) = run(&["tools", "testdata/shadow-names.json"]);
    assert_eq!(code, 1);
    assert!(out.contains("SK005-R08"));
}

#[test]
fn clean_inputs_exit_zero() {
    for a in [
        vec!["config", "testdata/clean.json"],
        vec!["tools", "testdata/clean-tools.json"],
        vec!["code", "testdata/clean-code"],
    ] {
        let (code, out, _) = run(&a);
        assert_eq!(code, 0, "{:?}\n{}", a, out);
        assert!(out.contains("No findings"));
    }
}

#[test]
fn every_finding_has_a_fix() {
    let (_, out, _) = run(&["config", "testdata/wide-scope.json"]);
    let findings = out.matches("- SK005-").count();
    let fixes = out.matches("Fix: ").count();
    assert!(findings > 0);
    assert_eq!(findings, fixes);
}

#[test]
fn fail_on_threshold() {
    let (c1, _, _) = run(&["tools", "testdata/shadow-names.json", "--fail-on", "high"]);
    assert_eq!(c1, 0);
    let (c2, _, _) = run(&["tools", "testdata/shadow-names.json", "--fail-on", "medium"]);
    assert_eq!(c2, 1);
}

#[test]
fn modes_are_distinct() {
    let (code, _, err) = run(&["config", "testdata/poisoned-tool.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("tools command"));
}

#[test]
fn json_output_is_deterministic() {
    for a in [
        vec!["config", "testdata/wide-scope.json", "--format", "json"],
        vec!["tools", "testdata/shadow-names.json", "--format", "json"],
        vec!["code", "testdata", "--format", "json"],
    ] {
        let (_, x, _) = run(&a);
        let (_, y, _) = run(&a);
        assert!(x.contains("\"findings\""));
        assert_eq!(x, y);
    }
}

#[test]
fn bad_usage_exits_two() {
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["nope", "x"]).0, 2);
    assert_eq!(run(&["config", "testdata/missing.json"]).0, 2);
    assert_eq!(
        run(&["config", "testdata/clean.json", "--format", "xml"]).0,
        2
    );
}

#[test]
fn version_flag() {
    let (code, out, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert!(out.contains("1.0.0"));
}

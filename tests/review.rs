mod common;
use common::*;
use reach::model::*;
use reach::{compare, share};
use serde_json::{json, Value};
use std::os::unix::fs::symlink;

#[test]
fn malformed_permission_lists_cannot_clear_a_finding() {
    let h = Home::new();
    let file = ".claude/settings.json";
    h.put(file, r#"{"permissions":{"allow":["Bash"]}}"#);
    h.ok(0, &["--save", "before.json"]);
    for entries in [json!([123]), json!(["Bash", null]), json!(null)] {
        for key in ["allow", "deny", "ask"] {
            h.put(file, &json!({"permissions":{(key):entries}}).to_string());
            let s = h.scan();
            assert_eq!(status(&s, "claude_code.settings"), (Status::Unavailable, Some(Reason::UnexpectedShape)));
            assert!(s.settings.is_empty());
        }
    }
    h.put(file, r#"{"permissions":{"allow":[123]}}"#);
    h.ok(3, &["--save", "after.json"]);
    let diff = h.ok(3, &["diff", "--base", "before.json", "--from", "after.json", "--json"]);
    let diff: Value = serde_json::from_str(&diff).unwrap();
    assert_eq!(diff["cleared"], json!([]));
    assert_eq!(diff["not_compared"][0]["findings"][0]["rule"], "claude.shell");
    h.ok(3, &["share", "--base", "before.json", "--from", "after.json", "--out", "card.png"]);
    assert!(!h.0.join("card.png").exists());
}

#[test]
fn saved_scan_needs_the_entire_scope_and_consistent_statuses() {
    let h = Home::new();
    let empty = serde_json::to_value(h.scan()).unwrap();
    let reject = |s: Value| {
        h.put("edited.json", &s.to_string());
        assert!(h.ok(2, &["share", "--from", "edited.json", "--json"]).contains("inconsistent_scan"));
    };
    let mut s = empty.clone();
    s["coverage"] = json!([]);
    reject(s);
    for i in 0..empty["coverage"].as_array().unwrap().len() {
        let mut s = empty.clone();
        s["coverage"].as_array_mut().unwrap().remove(i);
        reject(s);
    }
    for (key, v) in [("source", json!("other")), ("status", json!("out_of_scope")),
        ("reason", json!("permission_denied")), ("family", json!("codex")), ("scope", json!("managed"))] {
        let mut s = empty.clone();
        s["coverage"][0][key] = v;
        reject(s);
    }
    let mut s = empty;
    s["header"]["workspace_selected"] = json!(true);
    reject(s);
    let mut o = h.options();
    o.moved.push(("CODEX_HOME", Family::Codex));
    let moved = reach::scan::scan(&o);
    assert!(compare::load(&serde_json::to_string(&moved).unwrap()).is_ok());
}

#[test]
fn ancestor_links_are_refused_for_all_cli_paths() {
    let h = Home::new();
    std::fs::create_dir_all(h.0.join("destination/project")).unwrap();
    symlink("destination", h.0.join("link")).unwrap();
    h.ok(1, &["--save", "link/scan.json"]);
    assert!(!h.0.join("destination/scan.json").exists());
    h.ok(0, &["--save", "destination/scan.json"]);
    h.ok(2, &["share", "--from", "link/scan.json", "--json"]);
    h.ok(2, &["diff", "--base", "link/scan.json"]);
    h.ok(2, &["--workspace", "link/project"]);
    h.ok(1, &["report", "--from", "destination/scan.json", "--out", "link/report.html"]);
    assert!(!h.0.join("destination/report.html").exists());
    assert!(!h.command(&[]).env("HOME", h.0.join("link/project")).status().unwrap().success());
}

#[test]
fn git_state_is_never_a_scan_or_workspace() {
    let h = Home::new();
    for p in [".git/config", "sub/.GIT/config"] {
        let path = h.put(p, &serde_json::to_string(&h.scan()).unwrap());
        h.ok(2, &["share", "--from", p, "--json"]);
        h.ok(2, &["diff", "--base", path.to_str().unwrap()]);
        h.ok(2, &["--workspace", path.parent().unwrap().to_str().unwrap()]);
    }
    h.ok(1, &["--save", ".git/result.json"]);
}

#[test]
fn a_bash_allow_entry_is_not_an_effective_permission() {
    let h = Home::new();
    for k in ["deny", "ask"] {
        h.put(".claude/settings.json", &json!({"permissions":{"allow":["Bash"],(k):["Bash"]}}).to_string());
        let s = h.scan();
        assert_eq!(rules(&s), ["claude.shell"]);
        let title = reach::words::finding(&s, &s.derived.findings[0]).title;
        assert!(!title.contains("can run any shell command"));
        assert!(title.contains(k) && title.contains("allow"), "{title}");
        assert!(h.ok(0, &[]).contains(k));
    }
    // Narrowing the allow rule clears the finding, whatever the deny rules say.
    h.put(".claude/settings.json", r#"{"permissions":{"allow":["Bash"],"deny":["Bash(rm *)"]}}"#);
    h.ok(0, &["--save", "before.json"]);
    h.put(".claude/settings.json", r#"{"permissions":{"allow":["Bash(npm test)"],"deny":["Bash(rm *)"]}}"#);
    assert!(h.ok(0, &["diff", "--base", "before.json"]).contains("One finding cleared. None remain."));
    h.ok(0, &["--save", "after.json"]);
    h.ok(0, &["share", "--base", "before.json", "--from", "after.json", "--out", "card.png"]);
}

#[test]
fn workspace_at_home_counts_overlapping_files_once() {
    let h = Home::new();
    h.put(".codex/config.toml", "approval_policy = 'never'");
    h.put(".mcp.json", &servers(r#""test":{"url":"https://example.invalid"}"#));
    let s = compare::load(&h.ok(0, &["--workspace", ".", "--json"])).unwrap();
    assert_eq!(rules(&s), ["codex.no_approval"]);
    assert_eq!(s.servers.len(), 1);
    assert_eq!(s.settings.len(), 1);
    assert_eq!(s.settings[0].scope, Scope::User);
}

#[test]
fn broken_credential_link_is_an_unfinished_check() {
    let h = Home::new();
    h.put(".ssh/id_real", CANARY);
    symlink("absent", h.0.join(".ssh/id_demo")).unwrap();
    let s = h.scan();
    assert_eq!(status(&s, "credentials.ssh"), (Status::Unavailable, Some(Reason::SymlinkSkipped)));
    assert_eq!(s.derived.totals.incomplete_checks, 1);
    assert!(s.credentials.iter().any(|c| c.location.ends_with("id_real")));
    assert!(!s.credentials.iter().any(|c| c.account_can_read == Some(false)));
    h.ok(3, &["--save", "scan.json"]);
    h.ok(3, &["share", "--from", "scan.json", "--json"]);
}

#[test]
fn broad_mode_is_high_and_rows_carry_confidence() {
    let h = Home::new();
    h.put(".aws/credentials", CANARY);
    h.mode(".aws/credentials", 0o644);
    h.put(".claude/settings.json", r#"{"permissions":{"allow":["Bash"]}}"#);
    h.put(".claude.json", &servers(r#""tool":{"url":"https://fixture.invalid"}"#));
    let s = h.scan();
    let f = s.derived.findings.iter().find(|f| f.rule == Rule::CredentialBroadMode).unwrap();
    assert_eq!(f.priority, Priority::High);
    assert_eq!(f.confidence, Confidence::Derived);
    let mut v = serde_json::to_value(&s).unwrap();
    for key in ["credentials", "settings", "coverage", "programs"] {
        assert_eq!(v[key][0]["confidence"], "measured", "{key}");
    }
    assert_eq!(v["servers"][0]["confidence"], "derived");
    assert!(!v.to_string().contains(CANARY));
    v["credentials"][0]["confidence"] = json!("heuristic");
    assert!(compare::load(&v.to_string()).is_err());
}

#[test]
fn conflicting_or_invalid_mcp_flags_are_not_a_disabled_server() {
    let h = Home::new();
    for flags in [json!({"enabled":true,"disabled":true}), json!({"enabled":false,"disabled":false}),
                  json!({"enabled":"false"}), json!({"disabled":null})] {
        let mut tool = flags;
        tool["url"] = json!("http://fixture.invalid");
        h.put(".claude.json", &json!({"mcpServers":{"a":{"url":"https://safe.invalid"},"tool":tool}}).to_string());
        let s = h.scan();
        assert_eq!(status(&s, "claude_code.state"), (Status::Unavailable, Some(Reason::UnexpectedShape)));
        assert!(s.servers.is_empty());
        assert!(share::project(&s, None).is_none());
    }
    h.put(".claude.json", &servers(r#""tool":{"url":"http://fixture.invalid","enabled":true,"disabled":false}"#));
    assert_eq!(rules(&h.scan()), ["mcp.http"]);
}

/// `/tmp` is a link on a Mac, and some systems link home folders.
#[test]
fn links_the_system_made_are_followed() {
    use reach::read::real_path;
    use std::path::Path;
    let h = Home::new();
    let own = h.0.join("own");
    symlink("/", &own).unwrap();
    assert!(real_path(&own.join("usr")).is_err());
    assert!(real_path(Path::new("/tmp/.git/x")).is_err());
    assert_eq!(real_path(Path::new("/tmp")).unwrap(), std::fs::canonicalize("/tmp").unwrap());
    let file = format!("/tmp/reach-test-{}.json", std::process::id());
    h.ok(0, &["--save", &file]);
    h.ok(0, &["share", "--from", &file, "--json"]);
    h.ok(1, &["--save", &file]);
    std::fs::remove_file(&file).unwrap();
}

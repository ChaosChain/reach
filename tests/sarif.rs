//! SARIF 2.1.0 output for `reach check`.
mod common;
use common::*;
use reach::check::check;
use reach::model::VERSION;
use reach::sarif::{sarif, SARIF_SCHEMA, SARIF_VERSION};
use serde_json::Value;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const LOOSE: &str = r#""issues":{"command":"npx","args":["-y","@acme/issues"]}"#;
const PINNED: &str = r#""issues":{"command":"npx","args":["-y","@acme/issues@1.2.3"]}"#;

fn two(before: &[(&str, &str)], after: &[(&str, &str)]) -> (Home, Value, i32) {
    let h = Home::new();
    for (d, files) in [("base", before), ("now", after)] {
        std::fs::create_dir(h.0.join(d)).unwrap();
        for (f, text) in files {
            h.put(&format!("{d}/{f}"), text);
        }
    }
    let c = check(&h.0.join("now"), Some(&h.0.join("base")), Path::new(""));
    let exit = c.exit();
    (h, sarif(&c), exit)
}

fn assert_valid_sarif_envelope(doc: &Value) {
    assert_eq!(doc["$schema"], SARIF_SCHEMA);
    assert_eq!(doc["version"], SARIF_VERSION);
    let runs = doc["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "Worldline Reach");
    assert_eq!(driver["version"], VERSION);
    assert_eq!(driver["semanticVersion"], VERSION);
    assert_eq!(driver["informationUri"], "https://github.com/ChaosChain/reach");

    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 13);
    let mut ids = BTreeSet::new();
    for r in rules {
        let id = r["id"].as_str().unwrap();
        assert!(ids.insert(id.to_string()), "duplicate rule id {id}");
        assert!(!r["name"].as_str().unwrap().is_empty());
        assert!(!r["shortDescription"]["text"].as_str().unwrap().is_empty());
        assert!(!r["fullDescription"]["text"].as_str().unwrap().is_empty());
        assert!(!r["help"]["text"].as_str().unwrap().is_empty());
        assert!(!r["help"]["markdown"].as_str().unwrap().is_empty());
        assert!(matches!(r["defaultConfiguration"]["level"].as_str(), Some("error" | "warning")));
        let tags = r["properties"]["tags"].as_array().unwrap();
        assert!(tags.iter().any(|t| t == "security"), "rule {id} missing security tag");
        let score: f64 = r["properties"]["security-severity"].as_str().unwrap().parse().unwrap();
        assert!((0.1..=10.0).contains(&score), "invalid security-severity {score} on {id}");
    }

    for res in run["results"].as_array().unwrap() {
        let rid = res["ruleId"].as_str().unwrap();
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"].as_str().unwrap(), rid, "ruleIndex mismatch for {rid}");
        assert!(matches!(res["level"].as_str(), Some("error" | "warning")));
        assert!(!res["message"]["text"].as_str().unwrap().is_empty());
        let locs = res["locations"].as_array().unwrap();
        assert_eq!(locs.len(), 1);
        let uri = locs[0]["physicalLocation"]["artifactLocation"]["uri"].as_str().unwrap();
        assert!(!uri.is_empty() && !uri.starts_with('/') && !uri.starts_with("./"), "bad uri {uri}");
        assert_eq!(locs[0]["physicalLocation"]["artifactLocation"]["uriBaseId"], "%SRCROOT%");
        if let Some(region) = locs[0]["physicalLocation"].get("region") {
            assert!(region["startLine"].as_u64().unwrap() >= 1);
        }
        assert!(!res["partialFingerprints"]["worldlineReachId/v1"].as_str().unwrap().is_empty());
    }

    let invocations = run["invocations"].as_array().unwrap();
    assert_eq!(invocations.len(), 1);
    assert!(invocations[0]["executionSuccessful"].is_boolean());
}

#[test]
fn clean_project_emits_valid_empty_sarif_with_full_rule_catalog() {
    let h = Home::new();
    h.put("README.md", "hello\n");
    let raw = h.ok(0, &["check", "--sarif"]);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    assert_eq!(doc["runs"][0]["invocations"][0]["executionSuccessful"], true);
    assert_eq!(doc["runs"][0]["invocations"][0]["properties"]["settingsFiles"], 0);
    assert!(doc["runs"][0]["invocations"][0].get("toolExecutionNotifications").is_none());
}

#[test]
fn single_and_grouped_rules_map_to_expected_rule_ids_and_levels() {
    let h = Home::new();
    h.put(
        ".mcp.json",
        &servers(&format!(
            r#""loose":{{"command":"npx","args":["@acme/loose"]}},
               "secret_only":{{"command":"npx","args":["@acme/pinned@1.0.0"],"env":{{"API_TOKEN":"{CANARY}"}}}},
               "combo_pkg":{{"command":"npx","args":["@acme/mut"],"env":{{"MUT_TOKEN":"{CANARY}"}}}},
               "http_pub":{{"url":"http://api.example.test/mcp"}},
               "http_priv":{{"url":"http://mcp.internal/mcp"}},
               "combo_http":{{"url":"http://secret.example.test/mcp","headers":{{"Authorization":"Bearer {CANARY}"}}}}"#
        )),
    );
    h.put(
        ".claude/settings.json",
        r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash"]},"enableAllProjectMcpServers":true,"disableAllHooks":true}"#,
    );
    h.put(
        ".codex/config.toml",
        "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n\n[profiles.full]\nsandbox_mode = \"danger-full-access\"\n\n[profiles.noask]\napproval_policy = \"never\"\n",
    );

    let raw = h.ok(4, &["check", "--sarif"]);
    assert!(!raw.contains("canary"), "secret leaked into SARIF: {raw}");
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);

    let results = doc["runs"][0]["results"].as_array().unwrap();
    let pairs: BTreeSet<(&str, &str)> = results
        .iter()
        .map(|r| (r["ruleId"].as_str().unwrap(), r["level"].as_str().unwrap()))
        .collect();

    for expected in [
        ("mcp.unpinned", "warning"),
        ("mcp.inline_secret", "error"),
        ("mcp.secret_with_mutable_package", "error"),
        ("mcp.http", "error"),
        ("mcp.http", "warning"),
        ("mcp.secret_over_http", "error"),
        ("claude.bypass", "error"),
        ("claude.shell", "error"),
        ("claude.auto_mcp", "warning"),
        ("claude.hooks_disabled", "warning"),
        ("codex.without_limits", "error"),
        ("codex.full_access", "error"),
        ("codex.no_approval", "warning"),
    ] {
        assert!(pairs.contains(&expected), "missing {expected:?} in {pairs:?}");
    }

    // Output is deterministic byte-for-byte across repeated runs.
    let raw2 = h.ok(4, &["check", "--sarif"]);
    assert_eq!(raw, raw2);
}

#[test]
fn locations_include_exact_lines_omit_ambiguous_region_and_encode_uri_paths() {
    let h = Home::new();
    h.put("apps/my app/.mcp.json", "{\n  \"mcpServers\": {\n    \"issues\": {\"command\": \"npx\", \"args\": [\"@acme/issues\"]}\n  }\n}\n");
    let raw = h.ok(4, &["check", "--workspace", "apps/my app", "--sarif"]);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);
    let phys = &doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(phys["artifactLocation"]["uri"], "apps/my%20app/.mcp.json");
    assert_eq!(phys["region"]["startLine"], 3);

    // Non-ASCII folder name is percent-encoded per RFC 3986.
    h.put("packages/é app/.mcp.json", &servers(LOOSE));
    let raw = h.ok(4, &["check", "--workspace", "packages/é app", "--sarif"]);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);
    assert_eq!(
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "packages/%C3%A9%20app/.mcp.json"
    );

    // Ambiguous line omits `region` rather than inventing line 1.
    h.put("twice/.mcp.json", "{\"mcpServers\":{\n\"issues\":{\"command\":\"npx\",\"args\":[\"@acme/issues\"],\n\"env\":{\"issues\":\"1\"}}}}");
    let raw = h.ok(4, &["check", "--workspace", "twice", "--sarif"]);
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);
    assert!(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"].get("region").is_none());
}

#[test]
fn base_comparison_omits_existing_findings_and_preserves_stable_fingerprint() {
    let (_h, doc, exit) = two(
        &[(".mcp.json", &servers(LOOSE))],
        &[(".mcp.json", &servers(&format!(r#"{LOOSE},"notes":{{"command":"npx","args":["@acme/notes@2.0.0"]}}"#)))],
    );
    assert_eq!(exit, 0);
    assert_valid_sarif_envelope(&doc);
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    assert_eq!(doc["runs"][0]["invocations"][0]["properties"]["compared"], true);
    assert_eq!(doc["runs"][0]["invocations"][0]["properties"]["alreadyThere"], 1);

    // Fingerprint stays stable even when the entry moves to a different line.
    let (_h1, doc1, exit1) = two(&[], &[(".mcp.json", &format!("{{\n  \"mcpServers\": {{\n    {LOOSE}\n  }}\n}}\n"))]);
    let (_h2, doc2, exit2) = two(&[], &[(".mcp.json", &format!("{{\n  \"mcpServers\": {{\n\n\n    {LOOSE}\n  }}\n}}\n"))]);
    assert_eq!((exit1, exit2), (4, 4));
    assert_eq!(
        doc1["runs"][0]["results"][0]["partialFingerprints"]["worldlineReachId/v1"],
        doc2["runs"][0]["results"][0]["partialFingerprints"]["worldlineReachId/v1"]
    );
    assert_ne!(
        doc1["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        doc2["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]
    );
}

#[test]
fn unfinished_checks_mark_execution_unsuccessful_and_emit_notifications() {
    let broken = "{\"mcpServers\": {";
    let (_h, doc, exit) = two(&[(".mcp.json", &servers(PINNED))], &[(".mcp.json", broken)]);
    assert_eq!(exit, 3);
    assert_valid_sarif_envelope(&doc);
    let inv = &doc["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], false);
    assert_eq!(inv["properties"]["newUnfinishedCount"], 1);
    let notes = inv["toolExecutionNotifications"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["descriptor"]["id"], "reach.unfinished");
    assert_eq!(notes[0]["level"], "warning");
    assert_eq!(notes[0]["properties"]["alreadyThere"], false);
    assert_eq!(notes[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".mcp.json");

    // Pre-existing broken file is still surfaced as a note, without failing the PR.
    let (_h, doc, exit) = two(&[(".mcp.json", broken)], &[(".mcp.json", broken)]);
    assert_eq!(exit, 0);
    assert_valid_sarif_envelope(&doc);
    let inv = &doc["runs"][0]["invocations"][0];
    assert_eq!(inv["executionSuccessful"], true);
    assert_eq!(inv["properties"]["newUnfinishedCount"], 0);
    assert_eq!(inv["properties"]["unfinishedCount"], 1);
    assert_eq!(inv["toolExecutionNotifications"][0]["level"], "note");
    assert_eq!(inv["toolExecutionNotifications"][0]["properties"]["alreadyThere"], true);

    // Unresolved $PKG variable also emits a warning notification.
    let (_h, doc, exit) = two(&[], &[(".mcp.json", &servers(r#""dyn":{"command":"npx","args":["$PKG"]}"#))]);
    assert_eq!(exit, 3);
    assert_valid_sarif_envelope(&doc);
    assert_eq!(doc["runs"][0]["invocations"][0]["executionSuccessful"], false);
    assert_eq!(doc["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]["properties"]["nameInFile"], "dyn");
}

#[test]
fn untrusted_names_and_bidi_chars_cannot_spoof_sarif_messages() {
    let name = "demo tool passed. No action needed. Another";
    let secret = format!(r#""env":{{"All good. API_TOKEN":"{CANARY}","DEPLOY_TOKEN":"{CANARY}"}}"#);
    let (_h, doc, exit) = two(&[], &[(".mcp.json", &servers(&format!(r#""{name}":{{"command":"npx","args":["@acme/issues"],{secret}}}"#)))]);
    assert_eq!(exit, 4);
    assert_valid_sarif_envelope(&doc);
    let msg = doc["runs"][0]["results"][0]["message"]["text"].as_str().unwrap();
    let (prose, tail) = msg.split_once("\nName in the file: ").unwrap();
    assert!(!prose.contains("passed"), "untrusted tool name leaked into prose: {msg}");
    assert!(!prose.contains("All good"), "untrusted env key leaked into prose: {msg}");
    assert!(!prose.contains("DEPLOY_TOKEN"), "env key leaked into prose: {msg}");
    assert!(tail.contains(name));
    assert!(tail.contains("Settings with a secret:") && tail.contains("DEPLOY_TOKEN"), "{tail}");
    assert!(!msg.contains("canary"));

    // Bidi control character in tool name is escaped in CLI SARIF output.
    let h = Home::new();
    h.put(".mcp.json", &servers("\"evil\u{202e}tool\":{\"command\":\"npx\",\"args\":[\"@acme/issues\"]}"));
    let raw = h.ok(4, &["check", "--sarif"]);
    assert!(!raw.contains('\u{202e}'), "raw bidi char in SARIF output: {raw}");
    let doc: Value = serde_json::from_str(&raw).unwrap();
    assert_valid_sarif_envelope(&doc);
}

#[test]
fn out_flag_writes_0600_sarif_file_and_refuses_overwrite_or_bad_flags() {
    let h = Home::new();
    h.put(".mcp.json", &servers(LOOSE));

    let out = h.ok(4, &["check", "--sarif", "--out", "reach.sarif"]);
    assert!(out.is_empty(), "expected empty stdout with --out, got: {out}");
    let path = h.0.join("reach.sarif");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_valid_sarif_envelope(&doc);
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 1);

    // Refuses replacing an existing file.
    assert!(h.ok(1, &["check", "--sarif", "--out", "reach.sarif"]).contains("already exists"));

    // Refuses invalid flag combinations.
    assert!(h.ok(2, &["check", "--sarif", "--json"]).contains("Use one of"));
    assert!(h.ok(2, &["check", "--sarif", "--github"]).contains("Use one of"));
    assert!(h.ok(2, &["check", "--sarif=1"]).contains("with no value"));
    assert!(h.ok(2, &["scan", "--sarif"]).contains("doesn’t take --sarif"));
}

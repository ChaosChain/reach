//! The release checks from the specification, A1 to A12.
mod common;
use common::*;
use reach::compare::{compare, load};
use reach::model::*;
use reach::{card, report, share};
use std::path::Path;

const APPS: &str = reach::sources::APPS;
const PIN_ONLY: &str = r#""issues":{"command":"npx","args":["-y","@acme/issues@1.2.3"]}"#;
const HTTP: &str = r#""design":{"url":"http://mcp.example.com/sse"}"#;

fn save(s: &Snapshot) -> String {
    serde_json::to_string_pretty(s).unwrap()
}

#[test]
fn a1_a_clean_account_is_quiet_and_unchanged() {
    let h = Home::new();
    let before = h.listing();
    assert!(h.ok(0, &["--help"]).contains("sends nothing"));
    assert!(h.ok(0, &["scope"]).contains("~/.aws/credentials"));
    let out = h.ok(0, &[]);
    assert!(out.contains("Reach found no agent settings in the locations it checked."), "{out}");
    for claim in ["safe", "protected", "secure"] {
        assert!(!out.to_lowercase().contains(claim), "{out}");
    }
    let s = h.scan();
    assert!(s.derived.empty.iter().any(|e| e.section == "findings" && e.outcome == "no_rule_matched"));
    assert_eq!(before, h.listing());
}

#[test]
fn a2_every_family_is_read_once_and_programs_are_not_run() {
    let h = Home::new();
    let one = servers(PIN_ONLY);
    for p in [".claude.json", ".cursor/mcp.json", ".gemini/settings.json", ".codeium/windsurf/mcp_config.json", ".kiro/settings/mcp.json"] {
        h.put(p, &one);
    }
    h.put(&format!("{APPS}/Claude/claude_desktop_config.json"), &one);
    h.put(&format!("{APPS}/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"), &one);
    h.put(&format!("{APPS}/Code/User/mcp.json"), &format!("{{\"servers\":{{{PIN_ONLY}}}}}"));
    h.put(".codex/config.toml", "[mcp_servers.issues]\ncommand = \"npx\"\nargs = [\"@acme/issues@1.2.3\"]\n");
    h.put(".config/opencode/opencode.json", r#"{"mcp":{"servers":{"issues":{"type":"local","command":["npx","-y","@acme/issues@1.2.3"]}}}}"#);
    h.put(".config/zed/settings.json", &format!("{{\"context_servers\":{{{PIN_ONLY}}}}}"));
    for n in ["claude", "codex"] {
        h.put(&format!(".local/bin/{n}"), &format!("#!/bin/sh\ntouch '{}/ran'\n", h.0.display()));
        h.mode(&format!(".local/bin/{n}"), 0o755);
    }
    let s = h.scan();
    assert_eq!((s.derived.totals.agent_configs, s.derived.totals.mcp_entries, s.derived.totals.findings), (11, 11, 0));
    assert!(s.programs.iter().all(|p| p.found == Found::Yes));
    h.ok(0, &[]);
    assert!(!h.0.join("ran").exists());
    // A program alone is not a configuration.
    let bare = Home::new();
    bare.put("bin/claude", "");
    bare.mode("bin/claude", 0o755);
    let s = bare.scan();
    assert_eq!(s.derived.totals.agent_configs, 0);
    assert_eq!(s.programs[0].found, Found::Yes);
}

#[test]
fn a4_settings_stay_in_their_own_file_and_profile() {
    let h = Home::new();
    h.put(".claude/settings.json", r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash(npm test)","Bash(*)"]},"disableAllHooks":true,"enableAllProjectMcpServers":true}"#);
    // Full access in one profile, never ask in another: not combined.
    h.put(".codex/config.toml", "approval_policy = \"on-request\"\n[profiles.fast]\nsandbox_mode = \"danger-full-access\"\n[profiles.quiet]\napproval_policy = \"never\"\n");
    let s = h.scan();
    assert_eq!(rules(&s), ["claude.auto_mcp", "claude.bypass", "claude.hooks_disabled", "claude.shell", "codex.full_access", "codex.no_approval"]);
    assert!(s.derived.groups.is_empty());
    let text = h.ok(0, &["--json"]);
    let html = report::html(&s, None);
    for f in &s.derived.findings {
        assert!(text.contains(&f.id));
        assert!(html.contains(&reach::terminal::short_id(&s, &f.id)));
    }
    // The same profile holds both: one group, still two findings.
    h.put(".codex/config.toml", "[profiles.fast]\nsandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
    let s = h.scan();
    assert_eq!(s.derived.groups.len(), 1);
    assert_eq!(s.derived.groups[0].kind, GroupKind::CodexWithoutLimits);
    assert_eq!(s.derived.totals.findings, 6);
    // An administrator's block is reported with the setting.
    h.put("managed/managed-settings.json", r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#);
    let s = h.scan();
    let f = s.derived.findings.iter().find(|f| f.rule == Rule::ClaudeBypass).unwrap();
    assert_eq!(f.priority, Priority::Review);
    assert!(reach::words::finding(&s, f).title.contains("managed setting blocks it"));
}

#[test]
fn a5_key_files_are_counted_once_and_never_opened() {
    let h = Home::new();
    h.put(".aws/credentials", CANARY);
    h.put(".ssh/id_ed25519", CANARY);
    h.put(".ssh/id_ed25519.pub", "public");
    h.put(".ssh/id_work.pem", CANARY); // matches two patterns
    h.put(".kube/config", CANARY);
    h.mode(".kube/config", 0o000);
    h.put(".npmrc", CANARY);
    h.mode(".npmrc", 0o644);
    let ws = h.0.join("project");
    h.put("project/.env", CANARY);
    h.put("project/.env.example", CANARY);
    let s = h.scan_in(&ws);
    let at = |l: &str| s.credentials.iter().filter(|c| c.location == l).collect::<Vec<_>>();
    assert_eq!(s.credentials.len(), 6, "{:?}", s.credentials);
    assert_eq!(at("~/.ssh/id_work.pem").len(), 1);
    assert_eq!(at("~/.kube/config")[0].account_can_read, Some(false));
    assert_eq!(at("<workspace>/.env").len(), 1);
    assert!(at("<workspace>/.env.example").is_empty());
    assert_eq!(rules(&s), ["credential.broad_mode"]);
    assert!(!save(&s).contains("canary"));
    // A folder that can't be looked into is a gap, not an absence.
    h.mode(".ssh", 0o000);
    let s = h.scan();
    h.mode(".ssh", 0o700);
    assert_eq!(status(&s, "credentials.ssh"), (Status::Unavailable, Some(Reason::PermissionDenied)));
}

#[test]
fn a6_one_edit_and_back_is_one_three_one() {
    let h = Home::new();
    h.put(".cursor/mcp.json", &servers(HTTP));
    h.put(".claude.json", &servers(PIN_ONLY));
    let first = h.scan();
    h.put(".claude.json", &servers(&format!(r#""issues":{{"command":"npx","args":["-y","@acme/issues"],"env":{{"ISSUES_TOKEN":"{CANARY}"}}}}"#)));
    let worse = h.scan();
    h.put(".claude.json", &servers(PIN_ONLY));
    let back = h.scan();
    assert_eq!([&first, &worse, &back].map(|s| s.derived.totals.findings), [1, 3, 1]);
    assert_eq!(worse.derived.groups.len(), 1);
    let (up, down) = (compare(&first, &worse).unwrap(), compare(&worse, &back).unwrap());
    assert_eq!((up.new.len(), up.cleared.len(), down.cleared.len(), down.new.len()), (2, 0, 2, 0));
    for c in [&up, &down] {
        assert!(c.added_entries.is_empty() && c.removed_entries.is_empty() && c.removed_with_subject.is_empty());
    }
    let s = share::project(&back, Some(&down)).unwrap();
    assert_eq!(serde_json::to_value(&s).unwrap(), serde_json::json!({"schema":"worldline.reach.share.v1","mode":"comparison","agent_configs":2,"mcp_entries":2,"findings":1,"previous_findings":3,"cleared":2,"added":0,"removed_with_subject":0}));
    assert_eq!(share::lines(&s).0, "Two findings cleared. One remains.");
}

#[test]
fn a7_removed_renamed_and_unreadable_are_not_fixes() {
    let h = Home::new();
    let bad = r#""issues":{"command":"npx","args":["@acme/issues"]}"#;
    h.put(".claude.json", &servers(bad));
    h.put(".cursor/mcp.json", &servers(HTTP));
    let before = h.scan();
    // Removed.
    h.put(".claude.json", &servers(""));
    let gone = h.scan();
    let c = compare(&before, &gone).unwrap();
    assert_eq!((c.cleared.len(), c.removed_with_subject.len(), c.removed_entries.len()), (0, 1, 1));
    assert!(!share::lines(&share::project(&gone, Some(&c)).unwrap()).0.contains("cleared"));
    // Renamed: one gone, one new.
    h.put(".claude.json", &servers(&bad.replace("issues\":{", "tickets\":{")));
    let c = compare(&before, &h.scan()).unwrap();
    assert_eq!((c.cleared.len(), c.removed_with_subject.len(), c.new.len()), (0, 1, 1));
    // Broken: nothing cleared, nothing to share, the other file still compares.
    h.put(".claude.json", "{ not json");
    h.put(".cursor/mcp.json", &servers(&HTTP.replace("http:", "https:")));
    let broken = h.scan();
    let c = compare(&before, &broken).unwrap();
    assert_eq!(c.cleared.iter().map(|f| f.rule).collect::<Vec<_>>(), [Rule::McpHttp]);
    assert_eq!(c.not_compared.len(), 1);
    assert_eq!(c.not_compared[0].findings.len(), 1);
    assert!(share::project(&broken, None).is_none() && share::project(&broken, Some(&c)).is_none());
    h.put("before.json", &save(&before));
    h.put("broken.json", &save(&broken));
    h.ok(3, &["share", "--from", "broken.json", "--out", "card.png"]);
    assert!(!h.0.join("card.png").exists());
    h.ok(3, &["diff", "--base", "before.json", "--from", "broken.json"]);
    // The file itself deleted: its findings went with it.
    std::fs::remove_file(h.0.join(".claude.json")).unwrap();
    let c = compare(&before, &h.scan()).unwrap();
    assert_eq!((c.removed_with_subject.len(), c.cleared.len()), (1, 1));
}

#[test]
fn a7_a_name_that_looks_like_a_secret_is_withheld_and_not_compared() {
    let h = Home::new();
    let key = "sk-abcdefghijklmnopqrstuvwx";
    h.put(".claude.json", &servers(&format!(r#""{key}":{{"command":"npx","args":["@acme/issues"]}}"#)));
    let a = h.scan();
    assert!(!save(&a).contains(key));
    h.put(".claude.json", &servers(&format!(r#""{key}":{{"command":"npx","args":["@acme/issues@1.0.0"]}}"#)));
    let b = h.scan();
    let c = compare(&a, &b).unwrap();
    assert!(c.cleared.is_empty() && !c.complete());
    assert!(share::project(&b, Some(&c)).is_none());
}

#[test]
fn a8_unusable_scans_are_refused_with_a_reason() {
    let h = Home::new();
    h.put(".claude.json", &servers(HTTP));
    h.put("project/.mcp.json", &servers(""));
    let s = h.scan();
    let good = save(&s);
    h.put("good.json", &good);
    h.put("project.json", &save(&h.scan_in(&h.0.join("project"))));
    h.put("other.json", &save(&h.scan_in(&h.0.join("managed"))));
    let cases = [
        ("malformed.json", good[..good.len() / 2].to_string(), "not_a_reach_scan"),
        ("schema.json", good.replace("reach.scan.v2", "estate.v1"), "not_a_reach_scan"),
        ("extra.json", good.replacen('{', "{\"path\":\"/etc/passwd\",", 1), "not_a_reach_scan"),
        ("rules.json", good.replace("\"ruleset_version\": \"5\"", "\"ruleset_version\": \"4\""), "ruleset_mismatch"),
        ("totals.json", good.replace("\"findings\": 1", "\"findings\": 0"), "inconsistent_scan"),
        ("hidden.json", good.replace("\"scheme\": \"http\"", "\"scheme\": \"https\""), "inconsistent_scan"),
    ];
    for (name, text, code) in cases {
        assert_ne!(text, good, "{name}");
        h.put(name, &text);
        let out = h.ok(2, &["share", "--from", name, "--json"]);
        assert!(out.contains(code), "{name}: {out}");
        h.ok(2, &["report", "--from", name, "--out", "r.html"]);
        assert!(!h.0.join("r.html").exists());
    }
    assert!(h.ok(2, &["diff", "--base", "good.json", "--from", "project.json"]).contains("different accounts or folders"));
    assert!(h.ok(2, &["diff", "--base", "other.json", "--from", "project.json"]).contains("different accounts or folders"));
    assert!(h.ok(1, &["explain", "R-00000000", "--from", "good.json"]).contains("This scan doesn’t contain that finding."));
    assert!(load(&good).is_ok());
}

#[test]
fn a9_hostile_files_are_bounded_and_reported() {
    let h = Home::new();
    let ws = h.0.join("project");
    h.put(".claude.json", r#"{"mcpServers":{"a":{"command":"x"},"a":{"command":"y"}}}"#);
    h.put(".codex/config.toml", "a = 1\na = 2\n");
    h.put("elsewhere/mcp.json", &servers(HTTP));
    std::os::unix::fs::symlink(h.0.join("elsewhere"), h.0.join(".cursor")).unwrap();
    h.put("real.json", "{}");
    std::fs::create_dir(h.0.join(".gemini")).unwrap();
    std::fs::hard_link(h.0.join("real.json"), h.0.join(".gemini/settings.json")).unwrap();
    std::fs::create_dir_all(h.0.join(".codeium/windsurf")).unwrap();
    assert!(std::process::Command::new("mkfifo").arg(h.0.join(".codeium/windsurf/mcp_config.json")).status().unwrap().success());
    std::fs::File::create(h.put("project/.mcp.json", "")).unwrap().set_len(17 << 20).unwrap();
    h.put("project/.vscode/mcp.json", r#"{"servers":["not a table"]}"#);
    h.put("project/.cursor/mcp.json", &"[".repeat(200_000));
    let start = std::time::Instant::now();
    let s = h.scan_in(&ws);
    assert!(start.elapsed().as_secs() < 5);
    for (source, reason) in [
        ("claude_code.state", Reason::DuplicateKey),
        ("codex.config", Reason::DuplicateKey),
        ("cursor.mcp", Reason::SymlinkSkipped),
        ("gemini_cli.settings", Reason::HardLinkSkipped),
        ("windsurf.mcp", Reason::NotARegularFile),
        ("claude_code.workspace_mcp", Reason::ScanLimitReached),
        ("vs_code.workspace_mcp", Reason::UnexpectedShape),
        ("cursor.workspace_mcp", Reason::InvalidConfig),
    ] {
        assert_eq!(status(&s, source), (Status::Unavailable, Some(reason)), "{source}");
    }
    assert!(s.servers.is_empty());
    assert!(s.derived.empty.iter().all(|e| e.section == "programs" || e.outcome == "some_checks_incomplete"));
    let out = h.ok(3, &["--workspace", "project"]);
    assert!(out.contains("Not checked: ~/.cursor/mcp.json"), "{out}");
}

#[test]
fn a9_a_secret_in_any_field_never_comes_out() {
    let h = Home::new();
    let sk = "sk-ant-canary0123456789abcdef";
    h.put(
        ".claude.json",
        &servers(&format!(
            r#""env":{{"command":"npx","args":["pkg"],"env":{{"API_KEY":"{CANARY}","{sk}":"x","PLAIN":"{sk}"}}}},
            "args":{{"command":"node","args":["s.js","--api-key","{CANARY}","--token={CANARY}","{sk}"]}},
            "cmd":{{"command":"API_TOKEN={CANARY} npx -y pkg@{sk}"}},
            "pkg":{{"command":"npx","args":["{sk}"]}},
            "head":{{"url":"https://x.example.com","headers":{{"Authorization":"Bearer {CANARY}"}}}},
            "url":{{"url":"https://user:{CANARY}@x.example.com/{CANARY}?api_key={CANARY}#{CANARY}"}},
            "host":{{"url":"https://{sk}.example.com/"}},
            "img":{{"command":"docker","args":["run","-e","API_TOKEN={CANARY}","acme/{sk}"]}},
            "{sk}":{{"command":"x"}}"#
        )),
    );
    h.put(".codex/config.toml", &format!("sandbox_mode = \"{CANARY}\"\n[profiles.{sk}]\napproval_policy = \"never\"\n[mcp_servers.t]\nurl = \"https://a.example.com\"\nhttp_headers = {{ X-Api-Key = \"{CANARY}\" }}\n"));
    h.put(".claude/settings.json", &format!(r#"{{"permissions":{{"defaultMode":"{CANARY}","allow":["Bash(curl {CANARY})"]}}}}"#));
    let s = h.scan();
    h.put("s.json", &save(&s));
    for l in ["env", "args", "cmd", "head", "url", "img", "t"] {
        assert_eq!(server(&s, l).secret, Secret::Literal, "{l}");
    }
    let mut all = save(&s) + &report::html(&s, None) + &h.ok(3, &[]) + &h.ok(3, &["--json"]) + &h.ok(3, &["share", "--from", "s.json"]);
    for f in &s.derived.findings {
        all += &h.ok(3, &["explain", &f.id]);
    }
    assert!(!all.contains("canary"), "leaked near: {:?}", all.find("canary").map(|i| &all[i.saturating_sub(120)..i + 20]));
    // A broken file with a secret in it must not be quoted in the error.
    h.put(".claude.json", &format!("{{\"mcpServers\": {CANARY}"));
    assert!(!h.ok(3, &[]).contains("canary"));
}

#[test]
fn a9_names_cannot_control_the_screen_or_the_page() {
    let h = Home::new();
    h.put(".claude.json", &servers("\"<script>alert(1)</script>\\u001b[2J\\u202e\\u200b\":{\"url\":\"http://mcp.example.com\"}"));
    let s = h.scan();
    let out = h.ok(0, &[]);
    assert!(!out.contains('\u{1b}') && !out.contains('\u{202e}') && !out.contains('\u{200b}'));
    assert!(out.contains("\\u{1b}"));
    let html = report::html(&s, None);
    assert!(!html.contains("<script") && !html.contains("href=") && !html.contains("src=") && html.contains("&lt;script&gt;"));
}

#[test]
fn a10_a_project_is_only_read_when_named() {
    let h = Home::new();
    h.put(".mcp.json", &servers(HTTP));
    h.put(".vscode/mcp.json", &format!("{{\"servers\":{{{HTTP}}}}}"));
    h.put(".env", CANARY);
    let out = h.ok(0, &["--json"]); // the current folder is this one
    assert!(!out.contains("mcp.example.com") && out.contains("workspace_not_selected"));
    assert!(h.ok(0, &["--workspace", ".", "--json"]).contains("mcp.example.com"));
    // One project's entry in the shared file, not the others.
    let ws = h.0.join("mine");
    std::fs::create_dir(&ws).unwrap();
    h.put(".claude.json", &format!(r#"{{"projects":{{"{}":{},"/other":{}}}}}"#, ws.display(), servers(HTTP), servers(PIN_ONLY)));
    let s = h.scan_in(&ws);
    assert_eq!(s.servers.iter().map(|x| x.label.as_deref().unwrap()).collect::<Vec<_>>(), ["design"]);
    std::os::unix::fs::symlink(&ws, h.0.join("link")).unwrap();
    for bad in ["link", "nowhere", ".mcp.json"] {
        assert!(h.ok(2, &["--workspace", bad]).contains("Nothing was scanned"));
    }
}

/// macOS stops the program the moment it tries any of these.
#[cfg(target_os = "macos")]
#[test]
fn a10_no_network_no_other_programs_no_key_files_no_git() {
    let h = Home::new();
    h.put(".claude.json", &servers(HTTP));
    h.put(".aws/credentials", CANARY);
    h.put(".ssh/id_ed25519", CANARY);
    h.put("project/.env", CANARY);
    h.put("project/.git/config", CANARY);
    h.put("project/.git/HEAD", "ref");
    let home = h.0.display();
    let profile = format!(
        "(version 1)(allow default)(deny network* (with send-signal SIGKILL))(deny process-fork (with send-signal SIGKILL))(deny file-read* (with send-signal SIGKILL) (subpath \"{home}/project/.git\"))"
    );
    let caged = |program: &str, args: &[&str]| {
        std::process::Command::new("/usr/bin/sandbox-exec").args(["-p", &profile, program]).args(args).env_clear().env("HOME", &h.0).current_dir(&h.0).output().unwrap()
    };
    // The cage works: each of these is killed.
    let git = format!("{home}/project/.git/HEAD");
    assert!(!caged("/bin/cat", &[&git]).status.success());
    assert!(!caged("/usr/bin/nc", &["-w1", "127.0.0.1", "9"]).status.success());
    assert!(!caged("/bin/sh", &["-c", "/bin/ls; true"]).status.success());
    // An explicit scan path must be rejected before even a metadata read.
    assert_eq!(caged(env!("CARGO_BIN_EXE_reach"), &["share", "--from", "project/.git/config", "--json"]).status.code(), Some(2));
    // Asking whether a file may be read is not reading it. The last-read time
    // tells them apart: set it far back, and see that only a real read moves it.
    let keys = [".aws/credentials", ".ssh/id_ed25519", "project/.env"].map(|k| h.0.join(k));
    let read_at = |p: &Path| std::os::unix::fs::MetadataExt::atime(&std::fs::metadata(p).unwrap());
    for k in &keys {
        assert!(std::process::Command::new("/usr/bin/touch").args(["-a", "-t", "202001010000"]).arg(k).status().unwrap().success());
    }
    let old = read_at(&keys[0]);
    let runs: [&[&str]; 10] = [
        &["--save", "a.json"],
        &["sends", "--from", "a.json"],
        &["--workspace", "project", "--save", "p.json"],
        &["scope"],
        &["explain", "R-0000000", "--from", "a.json"],
        &["diff", "--base", "a.json"],
        &["diff", "--base", "p.json", "--workspace", "project"],
        &["report", "--from", "a.json", "--out", "a.html"],
        &["share", "--from", "a.json", "--base", "a.json", "--out", "a.png"],
        &["share", "--from", "a.json", "--json"],
    ];
    for args in runs {
        let o = caged(env!("CARGO_BIN_EXE_reach"), args);
        let want = if args[0] == "explain" { 1 } else { 0 };
        assert_eq!(o.status.code(), Some(want), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    }
    assert!(keys.iter().all(|k| read_at(k) == old));
    std::fs::read(&keys[0]).unwrap();
    assert_ne!(read_at(&keys[0]), old, "this disk doesn't record reads, so the check above proves nothing");
}

#[test]
fn a11_equal_counts_give_equal_cards() {
    let (a, b) = (Home::new(), Home::new());
    a.put(".claude.json", &servers(HTTP));
    b.put(".cursor/mcp.json", &servers(r#""payroll-prod":{"url":"http://10.internal.example.org/x"}"#));
    let (x, y) = (a.scan(), b.scan());
    let (p, q) = (share::project(&x, None).unwrap(), share::project(&y, None).unwrap());
    assert_eq!(serde_json::to_string(&p).unwrap(), serde_json::to_string(&q).unwrap());
    let (i, j) = (card::png(&p).unwrap(), card::png(&q).unwrap());
    assert_eq!(i, j);
    assert_ne!(report::html(&x, None), report::html(&y, None));
    // Only the three chunks an image needs.
    let mut kinds = vec![];
    let mut at = 8;
    while at < i.len() {
        let n = u32::from_be_bytes(i[at..at + 4].try_into().unwrap()) as usize;
        kinds.push(String::from_utf8(i[at + 4..at + 8].to_vec()).unwrap());
        at += 12 + n;
    }
    kinds.dedup();
    assert_eq!(kinds, ["IHDR", "IDAT", "IEND"]);
    assert_eq!((u32::from_be_bytes(i[16..20].try_into().unwrap()), u32::from_be_bytes(i[20..24].try_into().unwrap())), (1200, 630));
}

#[test]
fn a11_outputs_are_new_private_files_only() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new();
    h.put(".claude.json", &servers(HTTP));
    h.ok(0, &["--save", "a.json"]);
    assert_eq!(std::fs::metadata(h.0.join("a.json")).unwrap().permissions().mode() & 0o777, 0o600);
    h.put("keep.txt", "mine");
    std::os::unix::fs::symlink(h.0.join("nowhere"), h.0.join("dangling")).unwrap();
    for target in ["keep.txt", "dangling", "a.json"] {
        h.ok(1, &["--save", target]);
        h.ok(1, &["report", "--from", "a.json", "--out", target]);
        h.ok(1, &["share", "--from", "a.json", "--out", target]);
    }
    assert_eq!(std::fs::read_to_string(h.0.join("keep.txt")).unwrap(), "mine");
    assert!(!h.0.join("nowhere").exists());
}

#[test]
fn a12_the_first_action_stays_first_with_fifty_tools_and_a_gap() {
    let h = Home::new();
    let many: Vec<String> = (0..50).map(|i| format!(r#""tool-{i}-with-a-rather-long-name-that-has-to-wrap":{{"command":"npx","args":["pkg-{i}"]}}"#)).collect();
    h.put(".claude.json", &servers(&many.join(",")));
    h.put(".cursor/mcp.json", &servers(&format!(r#""issues":{{"command":"npx","args":["issues"],"env":{{"API_TOKEN":"{CANARY}"}}}}"#)));
    h.put(".gemini/settings.json", "{");
    let out = h.ok(3, &[]);
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[2].contains("1 check not finished"), "{out}");
    assert!(lines[5].contains("The issues tool could run a different version with your secret."), "{out}");
    assert!(lines.iter().all(|l| l.chars().count() <= 80), "{out}");
    let html = report::html(&h.scan(), None);
    let at = |t: &str| html.find(t).unwrap_or_else(|| panic!("no {t}"));
    assert!(at("didn’t finish") < at("Change this first") && at("Change this first") < at("All findings"));
}

#[test]
fn wrong_use_is_refused_before_anything_is_read() {
    let h = Home::new();
    for args in [
        &["--nope"][..], &["frobnicate"], &["--workspace"], &["--json", "--json"], &["--save", "a", "--save", "b"], &["--workspace", "--json"], &["explain"], &["diff"], &["report", "--from", "x"],
        &["share", "--from", "x", "--json", "--out", "y"], &["diff", "--base", "x", "--from", "y", "--workspace", "."], &["scan", "--from", "x"], &["--version", "--json"], &["scope", "extra"],
    ] {
        h.ok(2, args);
    }
    assert!(h.listing().is_empty());
    for c in ["scan", "explain", "diff", "report", "share", "scope"] {
        assert!(h.ok(0, &[c, "--help"]).contains("reach share"));
    }
    let o = h.run(&["--json", "--nope"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(v["error"]["code"], "usage");
    assert!(o.stdout.is_empty());
}

#[test]
fn saved_scans_are_never_read_from_key_files_or_links() {
    let h = Home::new();
    h.put(".ssh/config", CANARY);
    h.put(".netrc", CANARY);
    h.put(".env", CANARY);
    h.put("a.json", &save(&h.scan()));
    std::os::unix::fs::symlink(h.0.join("a.json"), h.0.join("l.json")).unwrap();
    for f in [".ssh/config", ".netrc", ".env", ".NETRC", ".ENV"] {
        assert!(h.ok(2, &["share", "--from", f]).contains("where keys are kept"));
    }
    assert!(h.ok(2, &["share", "--from", "l.json"]).contains("link"));
}

#[test]
fn a_moved_settings_folder_makes_the_scan_partial() {
    let h = Home::new();
    let o = h.command(&[]).env("CODEX_HOME", "/somewhere/private").output().unwrap();
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(out.contains("CODEX_HOME") && !out.contains("/somewhere"), "{out}");
    let same = h.command(&[]).env("CODEX_HOME", h.0.join(".codex")).output().unwrap();
    assert_eq!(same.status.code(), Some(0));
}

#[test]
fn a_closed_pipe_is_not_success() {
    let h = Home::new();
    // Close the reading end first, or a quick scan could finish before it closes.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    assert_eq!(h.command(&["scope"]).stdout(writer).status().unwrap().code(), Some(1));
}

#[test]
fn ids_are_stable() {
    // Test vectors: changing these needs a new identity version.
    assert_eq!(digest("reach.test", &["a", "bc"]), digest("reach.test", &["a", "bc"]));
    assert_ne!(digest("reach.test", &["a", "bc"]), digest("reach.test", &["ab", "c"]));
    let id = server_id(Family::ClaudeCode, "claude_code.state", Scope::User, "issues");
    let h = Home::new();
    h.put(".claude.json", &servers(PIN_ONLY));
    assert_eq!(server(&h.scan(), "issues").id, id);
    assert!(Path::new(&id).components().count() == 1 && id.len() == 32);
}

#[test]
fn the_published_examples_still_hold() {
    let read = |n: &str| std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("examples").join(n)).unwrap();
    let (before, after) = (load(&read("before.json")).unwrap(), load(&read("after.json")).unwrap());
    let s = share::project(&after, Some(&compare(&before, &after).unwrap())).unwrap();
    assert_eq!(s, serde_json::from_str(&read("share.json")).unwrap());
    let list = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/what-reach-reads.md")).unwrap();
    for s in reach::sources::all() {
        assert!(list.contains(&*s.rel.to_string_lossy()) || cfg!(not(target_os = "macos")), "{}", s.key);
    }
}

#[test]
fn cleared_is_only_said_when_it_is_known() {
    let npx = |a: &str| format!(r#""x":{{"command":"npx","args":["-y","{a}"]}}"#);
    let key = |v: &str| format!(r#""x":{{"command":"node","env":{{"API_KEY":"{v}"}}}}"#);
    for (was, now) in [
        (npx("pkg"), npx("${PKG}")),
        (npx("pkg"), r#""x":{"command":"bash","args":["-c","setup; npx -y pkg"]}"#.into()),
        (r#""x":{"url":"http://a.example.com"}"#.into(), r#""x":{"url":"${URL}"}"#.into()),
        (key("samekey-samekey"), key("${API_KEY:-samekey-samekey}")),
        (key("hunter2"), key("${API_KEY:-hunter2}")),
        (key("xcanary4f9a8b7c6D5e+aa=="), key("/canary4f9a/8b7c6D5e+aa==")),
        (npx("pkg"), r#""x":{"command":"op","args":["run","--","npx","-y","pkg"]}"#.into()),
        (npx("pkg"), r#""x":{"command":"timeout","args":["60","npx","-y","pkg"]}"#.into()),
        (npx("pkg"), r#""x":{"command":"uv","args":["run","--with","pkg","pkg"]}"#.into()),
        (npx("pkg"), r#""x":{"command":"my-wrapper","args":["npx -y pkg"]}"#.into()),
        (r#""x":{"command":"npx","args":["mcp-remote@1.0.0","http://m.example.com"]}"#.into(), r#""x":{"command":"npx","args":["mcp-remote@1.0.0","${URL}"]}"#.into()),
        (key("canary4f9a8b"), r#""x":{"command":"node","env":["API_KEY=canary4f9a8b"]}"#.into()),
        (npx("pkg"), r#""x":{"command":"npx","args":["-y","pkg"],"disabled":true}"#.into()),
    ] {
        let h = Home::new();
        h.put(".claude.json", &servers(&was));
        let a = h.scan();
        h.put(".claude.json", &servers(&now));
        let c = compare(&a, &h.scan()).unwrap();
        assert!(c.cleared.is_empty(), "{was} -> {now}");
    }
    let h = Home::new();
    h.put(".codex/config.toml", "sandbox_mode = \"danger-full-access\"");
    let a = h.scan();
    h.put(".codex/config.toml", "sandbox_mode = \"something-new\"");
    let c = compare(&a, &h.scan()).unwrap();
    assert!(c.cleared.is_empty() && c.undecided() == 1);
    // Replaced by a link to the same readable file: still a finding.
    let h = Home::new();
    h.put(".npmrc", "x");
    h.mode(".npmrc", 0o644);
    let a = h.scan();
    std::fs::rename(h.0.join(".npmrc"), h.0.join("real")).unwrap();
    std::os::unix::fs::symlink(h.0.join("real"), h.0.join(".npmrc")).unwrap();
    assert_eq!(compare(&a, &h.scan()).unwrap().remaining.len(), 1);
}

#[test]
fn nothing_is_said_to_remain_when_a_file_was_unreadable() {
    let h = Home::new();
    h.put(".claude.json", &servers(HTTP));
    h.put(".cursor/mcp.json", &servers(HTTP));
    h.ok(0, &["--save", "a.json"]);
    h.put(".cursor/mcp.json", &servers(&HTTP.replace("http:", "https:")));
    h.put(".claude.json", "{");
    h.ok(3, &["--save", "b.json"]);
    let out = h.ok(3, &["diff", "--base", "a.json", "--from", "b.json"]);
    assert!(!out.contains("None remain") && out.contains("1 finding can’t be called"), "{out}");
    h.ok(3, &["report", "--from", "b.json", "--base", "a.json", "--out", "r.html"]);
    assert!(std::fs::read_to_string(h.0.join("r.html")).unwrap().contains("1 couldn’t be compared"));
}

#[test]
fn new_findings_lead_the_card() {
    let s: share::Share = serde_json::from_str(r#"{"schema":"worldline.reach.share.v1","mode":"comparison","agent_configs":1,"mcp_entries":6,"findings":5,"previous_findings":1,"cleared":1,"added":5,"removed_with_subject":0}"#).unwrap();
    assert_eq!(share::lines(&s).0, "Five new, one cleared. Five remain.");
}

#[test]
fn a_huge_list_of_tools_is_refused_quickly() {
    let h = Home::new();
    let many: Vec<String> = (0..60_000).map(|i| format!(r#""t{i}":{{"command":"npx","args":["p{i}"]}}"#)).collect();
    h.put(".cursor/mcp.json", &servers(&many.join(",")));
    h.put(".claude.json", &servers(&many[..1000].join(",")));
    let start = std::time::Instant::now();
    let s = h.scan();
    assert!(start.elapsed().as_secs() < 3);
    assert_eq!(status(&s, "cursor.mcp"), (Status::Unavailable, Some(Reason::ScanLimitReached)));
    assert_eq!(s.servers.len(), 1000);
}

#[test]
fn suggested_commands_fit_the_scan() {
    let h = Home::new();
    h.put("MYFILES/.mcp.json", &servers(HTTP));
    let out = h.ok(0, &["--workspace", "MYFILES", "--save", "a.json"]);
    assert!(out.contains("reach diff --base a.json --workspace MYFILES"), "{out}");
    let id = &out[out.find("R-").unwrap()..][..10];
    assert!(h.ok(0, &["explain", id, "--from", "a.json"]).contains("reach --save before.json --workspace DIR"));
    // Every command it prints works as written.
    for l in out.lines().filter_map(|l| l.strip_prefix("  reach ")) {
        h.ok(0, &l.split(' ').collect::<Vec<_>>());
    }
}

#[test]
fn odd_names_stay_loadable_and_private() {
    let h = Home::new();
    let sk = "ghp_canaryCANARYcanaryCANARY1234567890";
    h.put(".claude.json", &servers(r#""":{"command":"x"},"\u0000unnamed:0":{"command":"y"},"\u009b31m\u202e":{"command":"z"}"#));
    h.put(".codex/config.toml", &format!("[profiles.{sk}]\nsandbox_mode = \"read-only\"\n[profiles.\"unnamed 1\"]\nsandbox_mode = \"read-only\"\n[profiles.\"[name withheld 1]\"]\nsandbox_mode = \"read-only\"\n"));
    h.put(&format!("project/.env.{sk}"), "x");
    let raw = h.ok(0, &["--workspace", "project", "--json"]);
    assert!(!raw.contains("canary") && !raw.contains('\u{9b}') && !raw.contains('\u{202e}'));
    assert!(raw.contains("\\u202e"));
    assert!(load(&raw).is_ok(), "{:?}", load(&raw).err());
}

#[test]
fn moving_claude_codes_folder_is_always_a_gap() {
    let h = Home::new();
    let o = h.command(&[]).env("CLAUDE_CONFIG_DIR", h.0.join(".claude")).output().unwrap();
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn a_profile_is_named_in_its_finding() {
    let h = Home::new();
    h.put(".codex/config.toml", "[profiles.fast]\nsandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
    assert!(h.ok(0, &[]).contains("Codex can run any command without asking when it uses the fast profile."));
}

#[test]
fn opencode_flags_risky_tools_and_keeps_close_clean_entries_quiet() {
    let h = Home::new();
    let secret = "sk-canaryOPENCODEsecret1234567890";
    // User global JSONC config (v2 `mcp.servers` + `mcp.timeout`):
    // - `risky` SHOULD be flagged: unpinned npm package + inline secret in `environment`
    // - `clean_local` looks close (uses `environment` + `npx`), but SHOULD NOT be flagged:
    //   pinned exact version + `{env:...}` reference
    // - `clean_remote` looks close (uses `Authorization` header), but SHOULD NOT be flagged:
    //   https:// + `{env:...}` reference
    // - `paused` is disabled and has no secret, so SHOULD NOT be flagged
    h.put(
        ".config/opencode/opencode.jsonc",
        &format!(
            r#"{{
  // OpenCode global config
  "$schema": "https://opencode.ai/config.json",
  "mcp": {{
    "timeout": {{ "startup": 5000 }},
    "servers": {{
      "risky": {{
        "type": "local",
        "command": ["npx", "-y", "@acme/tools"],
        "environment": {{
          "API_KEY": "{secret}",
        }},
      }},
      "clean_local": {{
        "type": "local",
        "command": ["npx", "-y", "@acme/tools@1.2.3"],
        "environment": {{
          "API_KEY": "{{env:ACME_API_KEY}}",
        }},
      }},
      "clean_remote": {{
        "type": "remote",
        "url": "https://mcp.example.com/mcp",
        "headers": {{
          "Authorization": "Bearer {{env:ACME_REMOTE_TOKEN}}",
        }},
      }},
      "paused": {{
        "type": "local",
        "command": ["npx", "-y", "@acme/other"],
        "disabled": true,
      }},
    }},
  }},
}}"#
        ),
    );

    let s = h.scan();
    assert_eq!(status(&s, "opencode.config_jsonc"), (Status::Checked, None));
    assert_eq!(s.derived.totals.agent_configs, 1);
    assert_eq!(s.derived.totals.mcp_entries, 4);
    assert_eq!(rules(&s), ["mcp.inline_secret", "mcp.unpinned"]);
    assert_eq!(s.derived.groups.len(), 1);
    assert_eq!(s.derived.groups[0].kind, GroupKind::SecretWithMutablePackage);

    let risky = server(&s, "risky");
    assert_eq!((risky.family, risky.runs, risky.pin, risky.secret), (Family::Opencode, Runs::Npm, Pin::Mutable, Secret::Literal));
    assert_eq!(risky.literal_in, ["API_KEY"]);

    let clean_local = server(&s, "clean_local");
    assert_eq!((clean_local.runs, clean_local.pin, clean_local.secret), (Runs::Npm, Pin::Fixed, Secret::Reference));

    let clean_remote = server(&s, "clean_remote");
    assert_eq!((clean_remote.runs, clean_remote.pin, clean_remote.scheme, clean_remote.secret), (Runs::Remote, Pin::NotApplicable, Some(Scheme::Https), Secret::Reference));

    let paused = server(&s, "paused");
    assert!(!paused.enabled);

    // Ensure the secret never leaks into JSON or terminal output.
    let raw = h.ok(0, &["--json"]);
    assert!(!raw.contains(secret) && !raw.contains("canary"));
    assert!(load(&raw).is_ok());

    // Workspace configs (v1 legacy direct entries, toggle-only override, and `.opencode/opencode.json`).
    let ws = h.0.join("project");
    h.put(
        "project/opencode.json",
        r#"{
  "mcp": {
    "legacy_http": {
      "type": "remote",
      "url": "http://mcp.example.com/mcp",
      "enabled": true
    },
    "clean_local": {
      "enabled": false
    }
  }
}"#,
    );
    h.put(
        "project/.opencode/opencode.jsonc",
        r#"{
  "mcp": {
    "servers": {
      "local_bin": {
        "type": "local",
        "command": ["/usr/local/bin/my-mcp"],
      },
    },
  },
}"#,
    );
    let ws_scan = h.scan_in(&ws);
    assert_eq!(status(&ws_scan, "opencode.workspace_config"), (Status::Checked, None));
    assert_eq!(status(&ws_scan, "opencode.workspace_dir_config_jsonc"), (Status::Checked, None));
    assert_eq!(ws_scan.derived.totals.mcp_entries, 6);
    assert_eq!(rules(&ws_scan), ["mcp.http", "mcp.inline_secret", "mcp.unpinned"]);
    assert_eq!(server(&ws_scan, "local_bin").runs, Runs::Program);
    assert_eq!(server(&ws_scan, "local_bin").pin, Pin::NotApplicable);
}

#[test]
fn opencode_malformed_entries_stay_incomplete_and_never_look_clean() {
    // A bare string `command` is not valid in OpenCode and must remain unknown, not clean.
    let h = Home::new();
    h.put(
        ".config/opencode/opencode.json",
        r#"{"mcp":{"servers":{"bad_cmd":{"type":"local","command":"npx -y @acme/tools@1.2.3"}}}}"#,
    );
    let out = h.ok(3, &["--save", "s.json"]);
    assert!(out.contains("Not known: the bad_cmd tool"), "{out}");

    // Duplicate server names across v2 `mcp.servers` and legacy direct `mcp.<name>` fail closed.
    let h2 = Home::new();
    h2.put(
        ".config/opencode/opencode.json",
        r#"{"mcp":{"servers":{"dup":{"type":"local","command":["npx","-y","@acme/a@1.0.0"]}},"dup":{"type":"local","command":["npx","-y","@acme/b@1.0.0"]}}}"#,
    );
    let s2 = h2.scan();
    assert_eq!(status(&s2, "opencode.config"), (Status::Unavailable, Some(Reason::DuplicateKey)));
    assert!(s2.servers.is_empty());
}

#[test]
fn opencode_file_variable_references_are_not_inline_secrets() {
    let h = Home::new();
    h.put(
        ".config/opencode/opencode.json",
        &format!(
            r#"{{
  "mcp": {{
    "local_file_ref": {{
      "type": "local",
      "command": ["npx", "a@1.0.0"],
      "environment": {{
        "API_KEY": "{{file:~/.secrets/key}}"
      }}
    }},
    "remote_header_file_ref": {{
      "type": "remote",
      "url": "https://mcp.example.com/sse",
      "headers": {{
        "Authorization": "Bearer {{file:~/.secrets/key}}"
      }}
    }},
    "mixed_literal_still_flagged": {{
      "type": "local",
      "command": ["npx", "b@1.0.0"],
      "environment": {{
        "API_KEY": "{{file:~/.secrets/key}} {CANARY}"
      }}
    }}
  }}
}}"#
        ),
    );
    let s = h.scan();
    assert_eq!(status(&s, "opencode.config"), (Status::Checked, None));
    assert_eq!(server(&s, "local_file_ref").secret, Secret::Reference);
    assert_eq!(server(&s, "remote_header_file_ref").secret, Secret::Reference);
    assert_eq!(server(&s, "mixed_literal_still_flagged").secret, Secret::Literal);
    assert_eq!(rules(&s), ["mcp.inline_secret"]);
    assert_eq!(s.derived.findings.len(), 1);
    assert_eq!(s.derived.findings[0].subject, server(&s, "mixed_literal_still_flagged").id);
}

#[test]
fn zed_flags_risky_context_servers_and_keeps_close_clean_entries_quiet() {
    let h = Home::new();
    let secret = "ghp_canaryZEDtoken1234567890abcdef12";
    // User `~/.config/zed/settings.json` with JSONC comments & trailing commas:
    // - `risky_stdio` SHOULD be flagged: unpinned npx package + inline secret in `env`
    // - `clean_stdio` looks close (uses `npx` + `env`), but SHOULD NOT be flagged:
    //   pinned exact version + `${...}` env reference
    // - `clean_remote` looks close (uses `Authorization` header), but SHOULD NOT be flagged:
    //   https:// + `${...}` env reference
    // - `legacy_nested` tests Zed's older `command: { path, args, env }` object shape
    // - `paused` has `enabled: false` and no secret, so SHOULD NOT be flagged
    h.put(
        ".config/zed/settings.json",
        &format!(
            r#"{{
  // Zed user settings
  "theme": "One Dark",
  "context_servers": {{
    "risky_stdio": {{
      "command": "npx",
      "args": ["-y", "@acme/tools"],
      "env": {{
        "GITHUB_TOKEN": "{secret}",
      }},
      "enabled": true,
    }},
    "clean_stdio": {{
      "command": "npx",
      "args": ["-y", "@acme/tools@1.2.3"],
      "env": {{
        "GITHUB_TOKEN": "${{ACME_GITHUB_TOKEN}}",
      }},
      "enabled": true,
    }},
    "clean_remote": {{
      "url": "https://mcp.example.com/mcp",
      "headers": {{
        "Authorization": "Bearer ${{ACME_REMOTE_TOKEN}}",
      }},
    }},
    "legacy_nested": {{
      "command": {{
        "path": "uvx",
        "args": ["acme-mcp==2.0.0"],
        "env": {{
          "API_KEY": "${{ACME_PYPI_KEY}}",
        }},
      }},
    }},
    "paused": {{
      "command": "npx",
      "args": ["-y", "@acme/other"],
      "enabled": false,
    }},
  }},
}}"#
        ),
    );

    let s = h.scan();
    assert_eq!(status(&s, "zed.settings"), (Status::Checked, None));
    assert_eq!(s.derived.totals.agent_configs, 1);
    assert_eq!(s.derived.totals.mcp_entries, 5);
    assert_eq!(s.derived.totals.incomplete_checks, 0);
    assert_eq!(rules(&s), ["mcp.inline_secret", "mcp.unpinned"]);
    assert_eq!(s.derived.groups.len(), 1);
    assert_eq!(s.derived.groups[0].kind, GroupKind::SecretWithMutablePackage);

    let risky = server(&s, "risky_stdio");
    assert_eq!((risky.family, risky.runs, risky.pin, risky.secret), (Family::Zed, Runs::Npm, Pin::Mutable, Secret::Literal));
    assert_eq!(risky.literal_in, ["GITHUB_TOKEN"]);

    let clean_stdio = server(&s, "clean_stdio");
    assert_eq!((clean_stdio.runs, clean_stdio.pin, clean_stdio.secret), (Runs::Npm, Pin::Fixed, Secret::Reference));

    let clean_remote = server(&s, "clean_remote");
    assert_eq!((clean_remote.runs, clean_remote.pin, clean_remote.scheme, clean_remote.secret), (Runs::Remote, Pin::NotApplicable, Some(Scheme::Https), Secret::Reference));

    let legacy = server(&s, "legacy_nested");
    assert_eq!((legacy.runs, legacy.pin, legacy.secret), (Runs::Pypi, Pin::Fixed, Secret::Reference));

    assert!(!server(&s, "paused").enabled);

    // Ensure secrets never leak into JSON output and saved scan reloads cleanly.
    let raw = h.ok(0, &["--json"]);
    assert!(!raw.contains(secret) && !raw.contains("canary"));
    assert!(load(&raw).is_ok());

    // Workspace `.zed/settings.json` with unencrypted HTTP remote + extension secret.
    let ws = h.0.join("project");
    let ext_secret = "sk-canaryZEDextSecret1234567890abcd";
    h.put(
        "project/.zed/settings.json",
        &format!(
            r#"{{
  "context_servers": {{
    "http_remote": {{
      "url": "http://mcp.example.com/mcp"
    }},
    "github_ext": {{
      "settings": {{
        "github_personal_access_token": "{ext_secret}"
      }}
    }}
  }}
}}"#
        ),
    );
    let ws_scan = h.scan_in(&ws);
    assert_eq!(status(&ws_scan, "zed.workspace_settings"), (Status::Checked, None));
    assert_eq!(ws_scan.derived.totals.mcp_entries, 7);
    assert_eq!(rules(&ws_scan), ["mcp.http", "mcp.inline_secret", "mcp.inline_secret", "mcp.unpinned"]);
    // Extension entries without command/url stay unknown for version (never falsely clean).
    let ext = server(&ws_scan, "github_ext");
    assert_eq!((ext.runs, ext.pin, ext.secret), (Runs::Unknown, Pin::Unknown, Secret::Literal));
    assert_eq!(ext.literal_in, ["github_personal_access_token"]);
    assert!(!save(&ws_scan).contains(ext_secret));
}

#[test]
fn zed_comments_only_settings_and_malformed_context_servers() {
    let h = Home::new();
    h.put(".config/zed/settings.json", "// default comments-only Zed settings\n");
    let s = h.scan();
    assert_eq!(status(&s, "zed.settings"), (Status::Checked, None));
    assert_eq!(s.derived.totals.mcp_entries, 0);
    assert_eq!(s.derived.totals.incomplete_checks, 0);

    // Malformed nested command object (missing `path`) must stay unknown, never clean.
    h.put(".config/zed/settings.json", r#"{"context_servers":{"broken":{"command":{"args":["-y","@acme/tools@1.0.0"]}}}}"#);
    let out = h.ok(3, &["--save", "z.json"]);
    assert!(out.contains("Not known: the broken tool"), "{out}");
}

#[test]
fn kiro_flags_risky_mcp_servers_and_respects_disabled_and_workspace_scope() {
    let h = Home::new();
    let secret = "ghp_canaryKIROtoken1234567890abcdef12";
    // User `~/.kiro/settings/mcp.json`:
    // - `risky_uvx`: unpinned PyPI package + inline literal secret
    // - `clean_stdio`: pinned npm package + ${ENV} reference + autoApprove/disabledTools
    // - `paused`: disabled risky server (must not trigger findings)
    h.put(
        ".kiro/settings/mcp.json",
        &format!(
            r#"{{
  "mcpServers": {{
    "risky_uvx": {{
      "command": "uvx",
      "args": ["acme-mcp-tools@latest"],
      "env": {{
        "GITHUB_TOKEN": "{secret}"
      }},
      "disabled": false,
      "autoApprove": ["read_file"]
    }},
    "clean_stdio": {{
      "command": "npx",
      "args": ["-y", "@acme/tools@2.3.4"],
      "env": {{
        "API_KEY": "${{MY_API_KEY}}"
      }},
      "disabled": false,
      "autoApprove": ["read_file", "list_directory"],
      "disabledTools": ["delete_repository"]
    }},
    "paused": {{
      "command": "npx",
      "args": ["-y", "@acme/paused-tool"],
      "env": {{
        "API_TOKEN": "{secret}"
      }},
      "disabled": true
    }}
  }}
}}"#
        ),
    );
    let s = h.scan();
    assert_eq!(status(&s, "kiro.mcp"), (Status::Checked, None));
    assert_eq!(status(&s, "kiro.workspace_mcp"), (Status::OutOfScope, Some(Reason::WorkspaceNotSelected)));
    assert_eq!(s.derived.totals.agent_configs, 1);
    assert_eq!(s.derived.totals.mcp_entries, 3);
    // Disabled servers suppress `mcp.unpinned` but still report `mcp.inline_secret`
    // because the literal key remains in the settings file on disk.
    assert_eq!(s.derived.totals.findings, 3);
    assert_eq!(rules(&s), ["mcp.inline_secret", "mcp.inline_secret", "mcp.unpinned"]);
    assert_eq!(s.derived.groups.len(), 1);
    assert_eq!(s.derived.groups[0].kind, GroupKind::SecretWithMutablePackage);

    let risky = server(&s, "risky_uvx");
    assert_eq!((risky.family, risky.runs, risky.pin, risky.secret), (Family::Kiro, Runs::Pypi, Pin::Mutable, Secret::Literal));
    assert_eq!(risky.literal_in, ["GITHUB_TOKEN"]);

    let clean = server(&s, "clean_stdio");
    assert_eq!((clean.family, clean.runs, clean.pin, clean.secret), (Family::Kiro, Runs::Npm, Pin::Fixed, Secret::Reference));
    assert!(clean.enabled);

    let paused = server(&s, "paused");
    assert!(!paused.enabled);
    assert!(s.derived.findings.iter().any(|f| f.rule == Rule::McpInlineSecret && f.subject == paused.id));
    assert!(!s.derived.findings.iter().any(|f| f.rule == Rule::McpUnpinned && f.subject == paused.id));

    // Ensure secrets never leak into JSON output and saved scan reloads cleanly.
    let raw = h.ok(0, &["--json"]);
    assert!(!raw.contains(secret) && !raw.contains("canary"));
    assert!(load(&raw).is_ok());

    // Selecting HOME as workspace does not double-read `~/.kiro/settings/mcp.json`.
    let home_ws = h.scan_in(&h.0);
    assert_eq!(status(&home_ws, "kiro.mcp"), (Status::Checked, None));
    assert_eq!(status(&home_ws, "kiro.workspace_mcp"), (Status::OutOfScope, Some(Reason::SameFileAsHome)));
    assert_eq!(home_ws.derived.totals.mcp_entries, 3);

    // Workspace `<workspace>/.kiro/settings/mcp.json` with plain HTTP remote + inline bearer token.
    let ws = h.0.join("project");
    let bearer = "sk-canaryKIROremoteBearer1234567890ab";
    h.put(
        "project/.kiro/settings/mcp.json",
        &format!(
            r#"{{
  "mcpServers": {{
    "remote_http": {{
      "url": "http://mcp.example.com/v2/mcp",
      "headers": {{
        "Authorization": "Bearer {bearer}"
      }},
      "disabled": false,
      "autoApprove": ["*"]
    }}
  }}
}}"#
        ),
    );
    let ws_scan = h.scan_in(&ws);
    assert_eq!(status(&ws_scan, "kiro.workspace_mcp"), (Status::Checked, None));
    assert_eq!(ws_scan.derived.totals.mcp_entries, 4);
    assert_eq!(rules(&ws_scan), ["mcp.http", "mcp.inline_secret", "mcp.inline_secret", "mcp.inline_secret", "mcp.unpinned"]);
    let remote = server(&ws_scan, "remote_http");
    assert_eq!((remote.family, remote.runs, remote.scheme, remote.secret), (Family::Kiro, Runs::Remote, Some(Scheme::Http), Secret::Literal));
    assert!(!save(&ws_scan).contains(bearer));

    // Conflicting `enabled` and `disabled` flags fail closed as `UnexpectedShape`.
    h.put(".kiro/settings/mcp.json", r#"{"mcpServers":{"bad":{"command":"npx","args":["@acme/x@1.0.0"],"enabled":true,"disabled":true}}}"#);
    let bad_scan = h.scan();
    assert_eq!(status(&bad_scan, "kiro.mcp"), (Status::Unavailable, Some(Reason::UnexpectedShape)));
}

/// A scan saved before Reach read a file can't be compared with one saved after.
/// Without a new number, Reach would say the older scan may have been edited.
#[test]
fn reading_another_file_needs_a_new_ruleset_number() {
    assert_eq!((RULESET, reach::sources::all().len()), ("5", 30), "raise RULESET in src/model.rs and in the schema, then change both numbers here");
}

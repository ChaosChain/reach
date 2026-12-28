//! What each agent sends home: only what the settings show, and never "off"
//! when Reach couldn't be sure.
mod common;
use common::*;
use reach::compare::{compare, load};
use reach::model::*;
use reach::scan::{scan, Options};
use reach::terminal::{self, Style};
use reach::{report, share};

const APPS: &str = reach::sources::APPS;
const CLAUDE: &str = ".claude/settings.json";

fn state(s: &Snapshot, family: Family, data: Data) -> (Sending, Option<Unsure>) {
    let mut rows = s.derived.sends.iter().filter(|x| x.family == family && x.data == data);
    let x = rows.next().unwrap_or_else(|| panic!("no row for {family:?} {data:?}"));
    assert!(rows.next().is_none());
    assert_eq!(x.confidence, Confidence::Derived);
    assert_eq!(x.state == Sending::Unknown, x.unsure.is_some());
    (x.state, x.unsure)
}
fn claude(env: &str) -> [Sending; 2] {
    let h = Home::new();
    h.put(CLAUDE, &format!("{{\"env\":{{{env}}}}}"));
    let s = h.scan();
    [Data::UsageData, Data::ErrorReports].map(|d| state(&s, Family::ClaudeCode, d).0)
}
fn vs_code(text: &str) -> [Sending; 2] {
    let h = Home::new();
    h.put(&format!("{APPS}/Code/User/settings.json"), text);
    let s = h.scan();
    [Data::UsageData, Data::ErrorReports].map(|d| state(&s, Family::VsCode, d).0)
}

#[test]
fn claude_code_switches_follow_their_own_rules() {
    use Sending::*;
    let cases = [
        ("", [NotTurnedOff, NotTurnedOff]),
        (r#""DISABLE_TELEMETRY":"1""#, [Off, NotTurnedOff]),
        // Any value but an empty one turns these off, even one that reads as "no".
        (r#""DISABLE_TELEMETRY":"0""#, [Off, NotTurnedOff]),
        (r#""DISABLE_ERROR_REPORTING":"false""#, [NotTurnedOff, Off]),
        (r#""DISABLE_TELEMETRY":"""#, [NotTurnedOff, NotTurnedOff]),
        (r#""CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1""#, [Off, Off]),
        // This one is an ordinary switch.
        (r#""DO_NOT_TRACK":"1""#, [Off, NotTurnedOff]),
        (r#""DO_NOT_TRACK":"TRUE""#, [Off, NotTurnedOff]),
        (r#""DO_NOT_TRACK":"0""#, [NotTurnedOff, NotTurnedOff]),
        (r#""DO_NOT_TRACK":"maybe""#, [Unknown, NotTurnedOff]),
        // One clear switch settles it, whatever another one says.
        (r#""DO_NOT_TRACK":"maybe","DISABLE_TELEMETRY":"1""#, [Off, NotTurnedOff]),
        (r#""DISABLE_TELEMETRY":1"#, [Unknown, NotTurnedOff]),
        (r#""CLAUDE_CODE_USE_BEDROCK":"1""#, [OffByDefault, OffByDefault]),
        (r#""CLAUDE_CODE_USE_BEDROCK":"0""#, [NotTurnedOff, NotTurnedOff]),
        (r#""CLAUDE_CODE_USE_VERTEX":"1","CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST":"1""#, [NotTurnedOff, NotTurnedOff]),
        (r#""CLAUDE_CODE_USE_VERTEX":"1","CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST":"0""#, [NotTurnedOff, NotTurnedOff]),
        (r#""CLAUDE_CODE_USE_VERTEX":"1","CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST":"""#, [OffByDefault, OffByDefault]),
        (r#""CLAUDE_CODE_USE_VERTEX":"1","CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST":"?""#, [Unknown, Unknown]),
        (r#""DISABLE_TELEMETRY":"1","CLAUDE_CONFIG_DIR":"/elsewhere""#, [Unknown, Unknown]),
        (r#""DISABLE_TELEMETRYX":"1","disable_telemetry":"1""#, [NotTurnedOff, NotTurnedOff]),
    ];
    for (env, want) in cases {
        assert_eq!(claude(env), want, "{env}");
    }
}

#[test]
fn the_highest_file_that_sets_a_switch_wins() {
    let h = Home::new();
    h.put(CLAUDE, r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.put("project/.claude/settings.json", r#"{"env":{"DISABLE_TELEMETRY":""}}"#);
    let ws = h.0.join("project");
    let usage = |s: &Snapshot| state(s, Family::ClaudeCode, Data::UsageData);
    // Only the folder is affected, so an ordinary scan still says off.
    assert_eq!(usage(&h.scan()), (Sending::Off, None));
    assert_eq!(usage(&h.scan_in(&ws)), (Sending::NotTurnedOff, None));
    h.put("project/.claude/settings.local.json", r#"{"env":{"DISABLE_TELEMETRY":"yes"}}"#);
    let s = h.scan_in(&ws);
    assert_eq!(usage(&s), (Sending::Off, None));
    assert_eq!(s.derived.sends[0].source.as_deref(), Some("claude_code.workspace_local_settings"));
    let out = h.ok(0, &["sends", "--workspace", "project"]);
    assert!(out.contains("turned off in this folder") && out.contains("once the agent trusts it"), "{out}");
    h.put("managed/managed-settings.json", r#"{"env":{"DISABLE_TELEMETRY":""}}"#);
    assert_eq!(usage(&h.scan_in(&ws)), (Sending::NotTurnedOff, None));
    // Advice names a file where a change would count.
    let style = Style { width: 200, bold: false };
    let out = terminal::sends(&h.scan(), &style);
    assert!(out.contains("Only an administrator can change that file.") && !out.contains(r#""DISABLE_TELEMETRY": "1""#), "{out}");
    let h = Home::new();
    h.put(".codex/config.toml", "[analytics]\nenabled = false\n");
    h.put("project/.codex/config.toml", "[analytics]\nenabled = true\n");
    let s = h.scan_in(&h.0.join("project"));
    assert_eq!(state(&s, Family::Codex, Data::UsageData), (Sending::On, None));
    let out = terminal::sends(&s, &style);
    assert!(out.contains("turned on in this folder") && out.contains("set this under “[analytics]” in <workspace>/.codex/config.toml:"), "{out}");
}

#[test]
fn a_file_reach_could_not_read_is_never_called_off_or_on() {
    let h = Home::new();
    let usage = |s: &Snapshot| state(s, Family::ClaudeCode, Data::UsageData);
    h.put(CLAUDE, r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    // A file above the one that says off could say otherwise.
    h.put("managed/managed-settings.json", "{ broken");
    assert_eq!(usage(&h.scan()), (Sending::Unknown, Some(Unsure::FileNotRead)));
    // A file below it can't.
    h.put("managed/managed-settings.json", r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.put(CLAUDE, "{ broken");
    let s = h.scan();
    assert_eq!(usage(&s), (Sending::Off, None));
    assert_eq!(state(&s, Family::ClaudeCode, Data::ErrorReports), (Sending::Unknown, Some(Unsure::FileNotRead)));
    // Moved folders: the usual file isn't the one in use.
    let h = Home::new();
    h.put(CLAUDE, r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.put(".codex/config.toml", "[analytics]\nenabled = false\n");
    let moved = vec![("CLAUDE_CONFIG_DIR", Family::ClaudeCode), ("CODEX_HOME", Family::Codex), ("GEMINI_CLI_HOME", Family::GeminiCli)];
    h.put(".gemini/settings.json", r#"{"privacy":{"usageStatisticsEnabled":false}}"#);
    let s = scan(&Options { moved, ..h.options() });
    assert_eq!(usage(&s), (Sending::Unknown, Some(Unsure::FolderMoved)));
    assert_eq!(state(&s, Family::Codex, Data::UsageData), (Sending::Unknown, Some(Unsure::FolderMoved)));
    assert_eq!(state(&s, Family::GeminiCli, Data::UsageData), (Sending::Unknown, Some(Unsure::FolderMoved)));
    let o = h.command(&["sends"]).env("GEMINI_CLI_HOME", "/elsewhere").output().unwrap();
    assert!(String::from_utf8(o.stdout).unwrap().contains("Gemini CLI\n  Usage data: not known."));
    // Naming the usual home moves nothing.
    let o = h.command(&["sends"]).env("GEMINI_CLI_HOME", &h.0).output().unwrap();
    assert!(String::from_utf8(o.stdout).unwrap().contains("Gemini CLI\n  Usage data: turned off."));
    let o = h.command(&["sends"]).env("CLAUDE_CONFIG_DIR", "/elsewhere").output().unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8(o.stdout).unwrap().contains("Usage data: not known."));
}

#[test]
fn codex_and_gemini_are_read_from_their_own_setting() {
    use Sending::*;
    let codex = |text: &str| {
        let h = Home::new();
        h.put(".codex/config.toml", text);
        state(&h.scan(), Family::Codex, Data::UsageData).0
    };
    assert_eq!(codex("model = \"x\""), NotTurnedOff);
    assert_eq!(codex("[analytics]\nenabled = false"), Off);
    assert_eq!(codex("[analytics]\nenabled = true"), On);
    assert_eq!(codex("[analytics]\nenabled = \"false\""), Unknown);
    assert_eq!(codex("[feedback]\nenabled = false"), NotTurnedOff);
    // Current Codex ignores this table, so it settles nothing.
    assert_eq!(codex("[profiles.quiet.analytics]\nenabled = false"), NotTurnedOff);
    assert_eq!(codex("analytics = false"), Unknown);
    let gemini = |text: &str| {
        let h = Home::new();
        h.put(".gemini/settings.json", text);
        state(&h.scan(), Family::GeminiCli, Data::UsageData).0
    };
    assert_eq!(gemini("{}"), NotTurnedOff);
    assert_eq!(gemini("{ // note\n \"privacy\": {\"usageStatisticsEnabled\": false,}, }"), Off);
    assert_eq!(gemini(r#"{"privacy":{"usageStatisticsEnabled":true}}"#), On);
    assert_eq!(gemini(r#"{"privacy":{"usageStatisticsEnabled":"$NO"}}"#), Unknown);
    assert_eq!(gemini(r#"{"usageStatisticsEnabled":false}"#), NotTurnedOff);
    // The tools in the same file are still read.
    let h = Home::new();
    h.put(".gemini/settings.json", r#"{"privacy":{"usageStatisticsEnabled":false},"mcpServers":{"issues":{"command":"npx","args":["@acme/issues"]}}}"#);
    let s = h.scan();
    assert_eq!((s.derived.totals.mcp_entries, rules(&s)), (1, vec!["mcp.unpinned".to_string()]));
}

#[test]
fn vs_code_levels_and_older_settings() {
    use Sending::*;
    let cases = [
        ("{}", [NotTurnedOff, NotTurnedOff]),
        (r#"{"telemetry.telemetryLevel":"all"}"#, [On, On]),
        (r#"{"telemetry.telemetryLevel":"error"}"#, [Off, On]),
        (r#"{"telemetry.telemetryLevel":"crash"}"#, [Off, CrashReportsOnly]),
        ("{\n // quiet\n \"telemetry.telemetryLevel\": \"off\",\n}", [Off, Off]),
        (r#"{"telemetry.telemetryLevel":"none"}"#, [Unknown, Unknown]),
        (r#"{"telemetry":{"telemetryLevel":"off"}}"#, [Unknown, Unknown]),
        (r#"{"telemetry.telemetryLevel":"off","telemetry":{"telemetryLevel":"all"}}"#, [Unknown, Unknown]),
        ("", [NotTurnedOff, NotTurnedOff]),
        ("// nothing yet\n/* or here */", [NotTurnedOff, NotTurnedOff]),
        (r#"{"telemetry.telemetryLevel":"all","telemetry.enableTelemetry":false}"#, [Off, Off]),
        (r#"{"telemetry.enableCrashReporter":false}"#, [Off, Off]),
        (r#"{"telemetry.enableTelemetry":true}"#, [NotTurnedOff, NotTurnedOff]),
        (r#"{"telemetry.enableTelemetry":"no"}"#, [Unknown, Unknown]),
        (r#"{"telemetry.enableTelemetry":"no","telemetry.telemetryLevel":"off"}"#, [Off, Off]),
    ];
    for (text, want) in cases {
        assert_eq!(vs_code(text), want, "{text}");
    }
}

#[test]
fn it_never_changes_the_findings_or_the_counts() {
    let h = Home::new();
    h.put(".claude.json", &servers(r#""design":{"url":"http://mcp.example.com/sse"}"#));
    let before = h.scan();
    let card = share::project(&before, None).unwrap();
    let place = format!("{APPS}/Code/User/settings.json");
    h.put(&place, r#"{"telemetry.telemetryLevel":"all","mcp":{}}"#);
    let after = h.scan();
    assert_eq!(share::project(&after, None).unwrap(), card);
    assert_eq!(before.derived.findings, after.derived.findings);
    let c = compare(&before, &after).unwrap();
    assert!(c.complete() && c.new.is_empty());
    assert_eq!(c.changed.len(), 1);
    // Unreadable: said out loud, and the counts can still be shared.
    h.put(&place, "{ broken");
    let odd = h.scan();
    assert_eq!(state(&odd, Family::VsCode, Data::UsageData), (Sending::Unknown, Some(Unsure::FileNotRead)));
    assert_eq!(odd.derived.totals.incomplete_checks, 1);
    assert_eq!(share::project(&odd, None).unwrap(), card);
    let c = compare(&before, &odd).unwrap();
    assert!(!c.complete());
    assert!(share::project(&odd, Some(&c)).is_some());
    // Any other unread file still stops a card.
    h.put(".cursor/mcp.json", "{ broken");
    assert!(share::project(&h.scan(), None).is_none());
}

#[test]
fn values_are_never_kept_and_edited_scans_are_refused() {
    let h = Home::new();
    h.put(CLAUDE, &format!(r#"{{"env":{{"DISABLE_TELEMETRY":"{CANARY}","DO_NOT_TRACK":"{CANARY}","ANTHROPIC_API_KEY":"{CANARY}"}}}}"#));
    h.put(".codex/config.toml", &format!("[analytics]\nenabled = \"{CANARY}\"\n"));
    h.put(".gemini/settings.json", &format!(r#"{{"privacy":{{"usageStatisticsEnabled":"{CANARY}"}}}}"#));
    h.put(&format!("{APPS}/Code/User/settings.json"), &format!(r#"{{"telemetry.telemetryLevel":"{CANARY}","http.proxyAuthorization":"{CANARY}"}}"#));
    h.ok(0, &["--save", "a.json"]);
    let saved = std::fs::read_to_string(h.0.join("a.json")).unwrap();
    let s = load(&saved).unwrap();
    for text in [saved.clone(), h.ok(3, &["sends", "--from", "a.json"]), h.ok(3, &["sends", "--json"]), h.ok(0, &[]), report::html(&s, None)] {
        assert!(!text.contains(CANARY), "{text}");
        assert!(!text.contains("ANTHROPIC_API_KEY") && !text.contains("proxyAuthorization"));
    }
    let edited = saved.replacen("\"state\": \"unknown\"", "\"state\": \"off\"", 1);
    assert_ne!(edited, saved);
    h.put("edited.json", &edited);
    assert!(h.ok(2, &["sends", "--from", "edited.json", "--json"]).contains("inconsistent_scan"));
    // A scan from 0.1.0 is named as old, not as broken.
    h.put("old.json", r#"{"header":{"schema":"worldline.reach.scan.v1"}}"#);
    let out = h.ok(2, &["diff", "--base", "old.json"]);
    assert!(out.contains("different version of Reach"), "{out}");
}

#[test]
fn the_words_say_settings_and_not_sending() {
    // Through the library: the command also sees programs installed on this computer.
    let style = Style { width: 80, bold: false };
    let h = Home::new();
    let empty = h.scan();
    assert!(terminal::sends(&empty, &style).contains("Reach found none of the agents this covers"));
    assert!(!terminal::summary(&empty, &style, "", None).contains("send home"));
    h.put(CLAUDE, r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.put(".codex/config.toml", "");
    h.put(".cursor/mcp.json", &servers(""));
    let out = h.ok(0, &["sends"]);
    for want in ["Usage data: turned off.", "Set by env.DISABLE_TELEMETRY in ~/.claude/settings.json.", "Error reports: not turned off.", "set this under “env” in ~/.claude/settings.json:", r#""DISABLE_ERROR_REPORTING": "1""#, "set this in ~/.codex/config.toml:\n      [analytics]\n      enabled = false", "Not covered yet: Cursor.", "It doesn’t watch what is sent"] {
        assert!(out.contains(want), "{want}\n{out}");
    }
    assert!(!out.contains(r#""DISABLE_TELEMETRY": "1""#));
    let short = h.ok(0, &[]);
    assert!(short.contains("Claude Code · usage data: turned off · error reports: not turned off"), "{short}");
    assert!(short.contains("Codex · usage data: not turned off"));
    for claim in ["is sending", "secure", "private by", "nothing is sent", "safe"] {
        assert!(!out.to_lowercase().contains(claim) && !short.to_lowercase().contains(claim), "{claim}");
    }
    // Finding only a project's file doesn't mean the agent is installed.
    let h = Home::new();
    h.put("project/.gemini/settings.json", "{}");
    assert!(h.scan_in(&h.0.join("project")).derived.sends.is_empty());
}

#[test]
fn a_file_claude_code_would_refuse_settles_nothing() {
    let off = r#""env":{"DISABLE_TELEMETRY":"1","DISABLE_ERROR_REPORTING":"1"}"#;
    for text in [format!("{{ // note\n{off}}}"), format!("{{{off},}}")] {
        let h = Home::new();
        h.put(CLAUDE, &text);
        let s = h.scan();
        for d in [Data::UsageData, Data::ErrorReports] {
            assert_eq!(state(&s, Family::ClaudeCode, d), (Sending::Unknown, Some(Unsure::NotPlainJson)), "{text}");
        }
        let out = h.ok(3, &["sends"]);
        assert!(out.contains("has a comment or an extra comma") && !out.contains("To turn it off, set this under “env”"), "{out}");
        h.put(CLAUDE, &format!("{{{off}}}"));
        let c = compare(&s, &h.scan()).unwrap();
        assert_eq!((c.changed[0].before.as_str(), c.changed[0].after.as_str()), ("has comments or extra commas", "plain JSON"));
    }
}

#[test]
fn a_commented_project_file_with_no_switch_changes_nothing() {
    let h = Home::new();
    h.put(CLAUDE, r#"{"env":{"DISABLE_TELEMETRY":"1"}}"#);
    h.put("project/.claude/settings.json", "{ // ours\n\"permissions\":{}}");
    assert_eq!(state(&h.scan_in(&h.0.join("project")), Family::ClaudeCode, Data::UsageData), (Sending::Off, None));
}

#[test]
fn following_the_advice_turns_it_off() {
    let style = Style { width: 300, bold: false };
    for start in ["", "model = \"x\"\n", "[analytics]\nenabled = true\n"] {
        let h = Home::new();
        h.put(".codex/config.toml", start);
        let out = terminal::sends(&h.scan(), &style);
        let lines: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("      ")).collect();
        // Replace the old line when there is one, otherwise paste what was shown.
        let next = if start.contains("enabled") { start.replace("enabled = true", lines[0]) } else { format!("{start}{}\n", lines.join("\n")) };
        h.put(".codex/config.toml", &next);
        assert_eq!(state(&h.scan(), Family::Codex, Data::UsageData), (Sending::Off, None), "{next}");
    }
}

#[test]
fn an_odd_table_never_hides_the_findings_beside_it() {
    let http = r#""design":{"url":"http://mcp.example.com/sse"}"#;
    for odd in ["null", "true", "[]", "\"x\""] {
        let h = Home::new();
        h.put(".gemini/settings.json", &format!(r#"{{"privacy":{odd},"mcpServers":{{{http}}}}}"#));
        h.put(CLAUDE, &format!(r#"{{"env":{odd},"permissions":{{"defaultMode":"bypassPermissions","allow":["Bash"]}}}}"#));
        h.put(".codex/config.toml", "analytics = true\nsandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n");
        let s = h.scan();
        assert_eq!(rules(&s), ["claude.bypass", "claude.shell", "codex.full_access", "codex.no_approval", "mcp.http"], "{odd}");
        assert_eq!(s.derived.totals.incomplete_checks, 0);
        assert_eq!(s.derived.sends.len(), 4);
        assert!(s.derived.sends.iter().all(|x| x.unsure == Some(Unsure::ValueNotRecognised)));
        assert!(load(&serde_json::to_string(&s).unwrap()).is_ok());
        assert!(!report::html(&s, None).contains("<code>env</code>"));
    }
}

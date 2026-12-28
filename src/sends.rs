//! What each agent's settings say about the usage data and error reports it
//! sends to its maker. Settings only: Reach doesn't watch the network.
//! Defaults and precedence come from each maker's documentation, December 2026.
use crate::model::*;
use crate::sources::VS_CODE_SETTINGS;
use serde_json::{Map, Value};

/// Any value but an empty one counts, even `0`.
const PRESENT: [&str; 3] = ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"];
const NO_TRACK: &str = "DO_NOT_TRACK";
const PROVIDERS: [&str; 4] = ["CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_ANTHROPIC_AWS"];
const HOST: &str = "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST";
const CODEX: &str = "analytics.enabled";
const GEMINI: &str = "privacy.usageStatisticsEnabled";
const LEVEL: &str = "telemetry.telemetryLevel";
/// Older VS Code settings. Turning either off still turns everything off.
const OLD: [&str; 2] = ["telemetry.enableTelemetry", "telemetry.enableCrashReporter"];

pub const UNCLEAR: &str = "unclear";

/// Whether a stored setting is one of these, and not a permission setting.
pub fn is_key(key: &str) -> bool {
    key.starts_with("env.") || [CODEX, GEMINI, LEVEL].contains(&key) || OLD.contains(&key)
}

type Switches = Vec<(String, &'static str)>;

fn switch(v: &Value) -> &'static str {
    match v {
        Value::Bool(true) => "true",
        Value::Bool(false) => "false",
        _ => UNCLEAR,
    }
}

/// The `env` block of a Claude Code settings file. Keeps no value.
pub fn claude(m: &Map<String, Value>) -> Result<Switches, Reason> {
    let Some(env) = m.get("env") else { return Ok(vec![]) };
    let env = env.as_object().ok_or(Reason::UnexpectedShape)?;
    let mut out = vec![];
    for name in PRESENT {
        if let Some(v) = env.get(name) {
            out.push((format!("env.{name}"), v.as_str().map_or(UNCLEAR, |v| if v.is_empty() { "empty" } else { "set" })));
        }
    }
    // Ordinary on and off values.
    for name in PROVIDERS.into_iter().chain([NO_TRACK, HOST]) {
        if let Some(v) = env.get(name) {
            let v = v.as_str().map(str::to_ascii_lowercase);
            out.push((
                format!("env.{name}"),
                match v.as_deref() {
                    Some("1" | "true" | "yes" | "on") => "true",
                    Some("" | "0" | "false" | "no" | "off") => "false",
                    _ => UNCLEAR,
                },
            ));
        }
    }
    Ok(out)
}

/// One true-or-false setting inside a named table.
fn nested(m: &Map<String, Value>, key: &str) -> Result<Switches, Reason> {
    let (table, name) = key.split_once('.').unwrap_or((key, ""));
    match m.get(table) {
        None => Ok(vec![]),
        Some(t) => Ok(t.as_object().ok_or(Reason::UnexpectedShape)?.get(name).map(|v| (key.to_string(), switch(v))).into_iter().collect()),
    }
}
pub fn codex(m: &Map<String, Value>) -> Result<Switches, Reason> {
    nested(m, CODEX)
}
pub fn gemini(m: &Map<String, Value>) -> Result<Switches, Reason> {
    nested(m, GEMINI)
}

pub fn vs_code(m: &Map<String, Value>) -> Switches {
    let mut out = vec![];
    if let Some(v) = m.get(LEVEL) {
        out.push((LEVEL.to_string(), ["all", "error", "crash", "off"].into_iter().find(|k| v.as_str() == Some(k)).unwrap_or(UNCLEAR)));
    } else if m.contains_key("telemetry") {
        // Written as a table instead of a dotted name. VS Code decides whether that counts.
        out.push((LEVEL.to_string(), UNCLEAR));
    }
    out.extend(OLD.iter().filter_map(|k| Some((k.to_string(), switch(m.get(*k)?)))));
    out
}

/// Settings files that can hold these settings. The first one that sets a key wins.
fn files(f: Family) -> &'static [&'static str] {
    match f {
        Family::ClaudeCode => &["claude_code.managed_settings", "claude_code.workspace_local_settings", "claude_code.workspace_settings", "claude_code.settings"],
        Family::Codex => &["codex.workspace_config", "codex.config"],
        Family::GeminiCli => &["gemini_cli.workspace_settings", "gemini_cli.settings"],
        Family::VsCode => &[VS_CODE_SETTINGS],
        _ => &[],
    }
}

enum Won<'a> {
    By(&'a Setting),
    Nobody,
    /// A file that would have come first couldn't be read.
    Hidden(Unsure, &'a str),
}

struct View<'a> {
    family: Family,
    coverage: &'a [Coverage],
    settings: &'a [Setting],
}

impl<'a> View<'a> {
    fn moved(&self) -> bool {
        let place = format!("{}.location", name_of(&self.family));
        self.coverage.iter().any(|c| c.source == place)
    }

    fn winner(&self, key: &str) -> Won<'a> {
        for file in files(self.family) {
            let Some(c) = self.coverage.iter().find(|c| c.source == *file) else { continue };
            if c.scope == Scope::User && self.moved() {
                return Won::Hidden(Unsure::FolderMoved, file);
            }
            if c.status == Status::Unavailable {
                return Won::Hidden(Unsure::FileNotRead, file);
            }
            if let Some(s) = self.settings.iter().find(|s| s.source == *file && s.key == key && s.profile.is_none()) {
                return Won::By(s);
            }
        }
        Won::Nobody
    }

    fn row(&self, data: Data, state: Sending, by: Option<&Setting>) -> Sends {
        Sends { family: self.family, data, state, source: by.map(|s| s.source.clone()), key: by.map(|s| s.key.clone()), unsure: None, confidence: Confidence::Derived }
    }
    fn unknown(&self, data: Data, unsure: Unsure, source: &str, key: Option<&str>) -> Sends {
        Sends { family: self.family, data, state: Sending::Unknown, source: Some(source.into()), key: key.map(String::from), unsure: Some(unsure), confidence: Confidence::Derived }
    }

    /// Off when any one of `switches` says so. The second is the usual one.
    fn claude(&self, data: Data, switches: &[&str]) -> Sends {
        let on = |name: &str| match self.winner(&format!("env.{name}")) {
            Won::By(s) if matches!(s.value.as_str(), "set" | "true") => Some(s),
            _ => None,
        };
        let doubt = |name: &str| match self.winner(&format!("env.{name}")) {
            Won::By(s) if s.value == UNCLEAR => Some(self.unknown(data, Unsure::ValueNotRecognised, &s.source, Some(&s.key))),
            Won::Hidden(why, file) => Some(self.unknown(data, why, file, None)),
            _ => None,
        };
        if let Some(s) = switches.iter().find_map(|n| on(n)) {
            return self.row(data, Sending::Off, Some(s));
        }
        // With a cloud provider both start off. An app that starts Claude Code
        // for you can turn usage data back on.
        if let Some(s) = PROVIDERS.iter().find_map(|n| on(n)) {
            if data == Data::ErrorReports || (on(HOST).is_none() && doubt(HOST).is_none()) {
                return self.row(data, Sending::OffByDefault, Some(s));
            }
        }
        let doubts = switches.iter().chain(&PROVIDERS).chain(&[HOST]).find_map(|n| doubt(n));
        // Name the file that blanks the usual switch: a change below it won't count.
        let blanked = match self.winner(&format!("env.{}", switches[1])) {
            Won::By(s) => Some(s),
            _ => None,
        };
        doubts.unwrap_or_else(|| self.row(data, Sending::NotTurnedOff, blanked))
    }

    fn flag(&self, key: &str) -> Sends {
        let data = Data::UsageData;
        match self.winner(key) {
            Won::By(s) => match s.value.as_str() {
                "false" => self.row(data, Sending::Off, Some(s)),
                "true" => self.row(data, Sending::On, Some(s)),
                _ => self.unknown(data, Unsure::ValueNotRecognised, &s.source, Some(&s.key)),
            },
            Won::Nobody => self.row(data, Sending::NotTurnedOff, None),
            Won::Hidden(why, file) => self.unknown(data, why, file, None),
        }
    }

    fn vs_code(&self, data: Data) -> Sends {
        let mut old = OLD.iter().filter_map(|k| if let Won::By(s) = self.winner(k) { Some(s) } else { None });
        if let Some(s) = old.clone().find(|s| s.value == "false") {
            return self.row(data, Sending::Off, Some(s));
        }
        let level = match self.winner(LEVEL) {
            Won::Hidden(why, file) => return self.unknown(data, why, file, None),
            Won::By(s) => Some(s),
            Won::Nobody => None,
        };
        // `off` wins whatever the older settings say.
        if let Some(s) = level.filter(|s| s.value == "off") {
            return self.row(data, Sending::Off, Some(s));
        }
        if let Some(s) = old.find(|s| s.value == UNCLEAR).or(level.filter(|s| s.value == UNCLEAR)) {
            return self.unknown(data, Unsure::ValueNotRecognised, &s.source, Some(&s.key));
        }
        let state = match (level.map(|s| s.value.as_str()), data) {
            (None, _) => Sending::NotTurnedOff,
            (Some("all"), _) | (Some("error"), Data::ErrorReports) => Sending::On,
            (Some("crash"), Data::ErrorReports) => Sending::CrashReportsOnly,
            _ => Sending::Off,
        };
        self.row(data, state, level)
    }
}

/// Something of this agent's is on the computer, outside a chosen folder.
fn present(f: Family, coverage: &[Coverage], programs: &[Program]) -> bool {
    let moved = format!("{}.location", name_of(&f));
    programs.iter().any(|p| p.family == f && p.found == Found::Yes)
        || coverage.iter().any(|c| c.source == moved || (c.family == Some(f) && c.scope != Scope::Workspace && matches!(c.status, Status::Checked | Status::Unavailable)))
}

pub fn derive(coverage: &[Coverage], programs: &[Program], settings: &[Setting]) -> Vec<Sends> {
    let mut out = vec![];
    for family in [Family::ClaudeCode, Family::Codex, Family::VsCode, Family::GeminiCli] {
        if !present(family, coverage, programs) {
            continue;
        }
        let v = View { family, coverage, settings };
        match family {
            Family::ClaudeCode => {
                out.push(v.claude(Data::UsageData, &[PRESENT[0], PRESENT[1], NO_TRACK]));
                out.push(v.claude(Data::ErrorReports, &[PRESENT[0], PRESENT[2]]));
            }
            Family::VsCode => out.extend([Data::UsageData, Data::ErrorReports].map(|d| v.vs_code(d))),
            Family::Codex => out.push(v.flag(CODEX)),
            _ => out.push(v.flag(GEMINI)),
        }
    }
    out
}

/// Agents Reach found but has no answer for.
pub fn not_covered(s: &Snapshot) -> Vec<Family> {
    [Family::Cursor, Family::ClaudeDesktop, Family::Cline, Family::Windsurf].into_iter().filter(|f| present(*f, &s.coverage, &s.programs)).collect()
}

//! What each agent's settings say about the usage data and error reports it
//! sends to its maker. Settings only: Reach doesn't watch the network.
//! Defaults and precedence come from each maker's documentation, December 2026.
use crate::model::*;
use crate::sources::{MANAGED_DROPINS, MANAGED_SETTINGS, VS_CODE_SETTINGS};
use serde_json::{Map, Value};

/// Any value but an empty one counts, even `0`.
const PRESENT: [&str; 3] = ["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"];
const NO_TRACK: &str = "DO_NOT_TRACK";
const PROVIDERS: [&str; 4] = ["CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_ANTHROPIC_AWS"];
const HOST: &str = "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST";
const MOVED: &str = "CLAUDE_CONFIG_DIR";
/// The tables that hold these settings. Stored only when one isn't a table.
const TABLES: [&str; 4] = ["env", "analytics", "privacy", "telemetry"];
/// Stored when a Claude Code file has comments or trailing commas.
pub const FORMAT: &str = "format";
const CODEX: &str = "analytics.enabled";
const GEMINI: &str = "privacy.usageStatisticsEnabled";
const LEVEL: &str = "telemetry.telemetryLevel";
/// Older VS Code settings. Turning either off still turns everything off.
const OLD: [&str; 2] = ["telemetry.enableTelemetry", "telemetry.enableCrashReporter"];

pub const UNCLEAR: &str = "unclear";

/// Whether a stored setting is one of these, and not a permission setting.
pub fn is_key(key: &str) -> bool {
    key.starts_with("env.") || key == FORMAT || TABLES.contains(&key) || [CODEX, GEMINI, LEVEL].contains(&key) || OLD.contains(&key)
}

type Switches = Vec<(String, &'static str)>;

fn switch(v: &Value) -> &'static str {
    match v {
        Value::Bool(true) => "true",
        Value::Bool(false) => "false",
        _ => UNCLEAR,
    }
}

/// The `env` block of a Claude Code settings file. Keeps no value. `plain` is
/// false for text only a forgiving reader accepts, which Claude Code isn't. With
/// a `managed` file like that it doesn't start at all.
pub fn claude(m: &Map<String, Value>, plain: bool, managed: bool) -> Switches {
    let mut out = match m.get("env").map(Value::as_object) {
        None => vec![],
        Some(None) => vec![("env".to_string(), UNCLEAR)],
        Some(Some(env)) => claude_env(env),
    };
    // Otherwise it only matters when the file would have settled something.
    if !plain && (managed || !out.is_empty()) {
        out.push((FORMAT.to_string(), "not_plain_json"));
    }
    out
}

fn claude_env(env: &Map<String, Value>) -> Switches {
    let mut out = vec![];
    if env.get(MOVED).is_some_and(|v| v.as_str() != Some("")) {
        out.push((format!("env.{MOVED}"), "set"));
    }
    for name in PRESENT {
        if let Some(v) = env.get(name) {
            out.push((format!("env.{name}"), v.as_str().map_or(UNCLEAR, |v| if v.is_empty() { "empty" } else { "set" })));
        }
    }
    // Ordinary on and off values.
    for name in PROVIDERS.into_iter().chain([NO_TRACK, HOST]) {
        // An empty host setting is the same as none.
        if let Some(v) = env.get(name).filter(|v| name != HOST || v.as_str() != Some("")) {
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
    out
}

/// One true-or-false setting inside a named table.
fn nested(m: &Map<String, Value>, key: &str) -> Switches {
    let (table, name) = key.split_once('.').unwrap_or((key, ""));
    match m.get(table) {
        None => vec![],
        // The rest of the file still counts, so its findings must not be lost.
        Some(t) => match t.as_object() {
            None => vec![(table.to_string(), UNCLEAR)],
            Some(t) => t.get(name).map(|v| (key.to_string(), switch(v))).into_iter().collect(),
        },
    }
}
pub fn codex(m: &Map<String, Value>) -> Switches {
    nested(m, CODEX)
}
pub fn gemini(m: &Map<String, Value>) -> Switches {
    nested(m, GEMINI)
}

pub fn vs_code(m: &Map<String, Value>) -> Switches {
    let mut out = vec![];
    if let Some(v) = m.get(LEVEL) {
        out.push((LEVEL.to_string(), ["all", "error", "crash", "off"].into_iter().find(|k| v.as_str() == Some(k)).unwrap_or(UNCLEAR)));
    }
    if m.contains_key("telemetry") {
        // Written as a table instead of a dotted name. VS Code decides whether that counts.
        out.push(("telemetry".to_string(), UNCLEAR));
    }
    out.extend(OLD.iter().filter_map(|k| Some((k.to_string(), switch(m.get(*k)?)))));
    out
}

/// Settings files that can hold these settings. The first one that sets a key wins.
fn files(f: Family) -> &'static [&'static str] {
    match f {
        Family::ClaudeCode => &[MANAGED_DROPINS, MANAGED_SETTINGS, "claude_code.workspace_local_settings", "claude_code.workspace_settings", "claude_code.settings"],
        Family::Codex => &["codex.workspace_config", "codex.config"],
        Family::GeminiCli => &["gemini_cli.workspace_settings", "gemini_cli.settings"],
        Family::VsCode => &[VS_CODE_SETTINGS],
        _ => &[],
    }
}

enum Won<'a> {
    By(&'a Setting),
    Nobody,
    /// A file that would have come first can't be relied on.
    Hidden(Unsure, &'a str, Option<&'a str>),
}

struct View<'a> {
    family: Family,
    coverage: &'a [Coverage],
    settings: &'a [Setting],
}

impl<'a> View<'a> {
    fn moved(&self) -> bool {
        let place = format!("{}.location", name_of(&self.family));
        let row = format!("env.{MOVED}");
        self.coverage.iter().any(|c| c.source == place)
            || self.settings.iter().any(|s| s.family == self.family && s.scope != Scope::Workspace && s.key == row)
    }

    fn winner(&self, key: &str) -> Won<'a> {
        for file in files(self.family) {
            let Some(c) = self.coverage.iter().find(|c| c.source == *file) else { continue };
            if c.scope == Scope::User && self.moved() {
                return Won::Hidden(Unsure::FolderMoved, file, None);
            }
            if c.status == Status::Unavailable {
                return Won::Hidden(Unsure::FileNotRead, file, None);
            }
            let row = |key: &str| self.settings.iter().find(|s| s.source == *file && s.key == key && s.profile.is_none());
            if row(FORMAT).is_some() {
                return Won::Hidden(Unsure::NotPlainJson, file, None);
            }
            if let Some(s) = TABLES.iter().find_map(|t| row(t)) {
                return Won::Hidden(Unsure::ValueNotRecognised, file, Some(&s.key));
            }
            if let Some(s) = row(key) {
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
            Won::Hidden(why, file, key) => Some(self.unknown(data, why, file, key)),
            _ => None,
        };
        if let Some(s) = switches.iter().find_map(|n| on(n)) {
            return self.row(data, Sending::Off, Some(s));
        }
        // With a cloud provider both start off. When another app hosts Claude
        // Code, the provider in these files is ignored.
        if let (Some(s), Won::Nobody) = (PROVIDERS.iter().find_map(|n| on(n)), self.winner(&format!("env.{HOST}"))) {
            return self.row(data, Sending::OffByDefault, Some(s));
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
            Won::Hidden(why, file, key) => self.unknown(data, why, file, key),
        }
    }

    fn vs_code(&self, data: Data) -> Sends {
        let mut old = OLD.iter().filter_map(|k| if let Won::By(s) = self.winner(k) { Some(s) } else { None });
        if let Some(s) = old.clone().find(|s| s.value == "false") {
            return self.row(data, Sending::Off, Some(s));
        }
        let level = match self.winner(LEVEL) {
            Won::Hidden(why, file, key) => return self.unknown(data, why, file, key),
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
    [Family::Cursor, Family::ClaudeDesktop, Family::Cline, Family::Windsurf, Family::Opencode, Family::Zed, Family::Kiro].into_iter().filter(|f| present(*f, &s.coverage, &s.programs)).collect()
}

//! Runs the checks in `sources` and nothing else.
use crate::model::*;
use crate::parse;
use crate::read::{Miss, Reader};
use crate::rules;
use crate::sends;
use crate::servers;
use crate::sources::*;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub struct Options {
    pub home: PathBuf,
    /// A real, resolved folder the person named.
    pub workspace: Option<PathBuf>,
    /// Read that folder's own settings and nothing else on this computer.
    pub folder_only: bool,
    pub managed_root: PathBuf,
    pub program_dirs: Vec<PathBuf>,
    /// Families whose files an environment setting has moved.
    pub moved: Vec<(&'static str, Family)>,
    pub now: String,
}

impl Options {
    pub fn from_environment(workspace: Option<PathBuf>) -> Result<Options, &'static str> {
        let home = std::env::var_os("HOME").map(PathBuf::from).filter(|h| h.is_absolute()).ok_or("home_not_set")?;
        let home = crate::read::resolved_directory(&home, false).map_err(|_| "home_not_found")?;
        let moved = MOVED_BY
            .iter()
            // Setting CLAUDE_CONFIG_DIR moves .claude.json even when it names the usual folder.
            .filter(|(var, family, usual)| std::env::var_os(var).is_some_and(|v| !v.is_empty() && (*family == Family::ClaudeCode || Path::new(&v) != home.join(usual))))
            .map(|(var, family, _)| (*var, *family))
            .collect();
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        Ok(Options { home, workspace, folder_only: false, managed_root: MANAGED_ROOT.into(), program_dirs: SYSTEM_PROGRAM_DIRS.iter().map(PathBuf::from).collect(), moved, now: utc(secs) })
    }

    /// For checking a project: no home folder, no administrator's settings, no programs.
    pub fn folder(folder: PathBuf) -> Options {
        Options { home: folder.clone(), workspace: Some(folder), folder_only: true, managed_root: MANAGED_ROOT.into(), program_dirs: vec![], moved: vec![], now: utc(0) }
    }
}

/// Seconds since 1970 as `2026-12-27T18:00:00Z`.
pub fn utc(secs: u64) -> String {
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}

pub fn shown(scope: Scope, rel: &str) -> String {
    match scope {
        Scope::User => format!("~/{rel}"),
        Scope::Workspace => format!("<workspace>/{rel}"),
        Scope::Managed => format!("{MANAGED_ROOT}/{rel}"),
    }
}

/// The settings as written, kept in memory only to tell whether an entry was
/// touched. It can hold secrets: never print, save or serialize it.
#[derive(Default)]
pub struct Raw {
    pub entries: HashMap<String, Value>,
    pub files: HashMap<String, Map<String, Value>>,
}

#[derive(Default)]
struct Rows {
    raw: Option<Raw>,
    coverage: Vec<Coverage>,
    servers: Vec<Server>,
    settings: Vec<Setting>,
    credentials: Vec<Credential>,
    /// OpenCode tools that one file switches off (with their row) or on, and
    /// how much say that file has.
    opencode_off: Vec<(String, String, u8)>,
    opencode_on: Vec<(String, u8)>,
}

impl Rows {
    fn cover(&mut self, source: &str, family: Option<Family>, scope: Scope, location: String, status: Status, reason: Option<Reason>) {
        self.coverage.push(Coverage { confidence: Confidence::Measured, source: source.into(), family, scope, location, status, reason });
    }

    /// The one way to add an entry, so `reach check` can compare all of them.
    fn server(&mut self, family: Family, source: &str, scope: Scope, label: &str, i: usize, v: &Value) {
        let row = servers::read(family, source, scope, label, i, v);
        if let Some(raw) = &mut self.raw {
            raw.entries.insert(row.id.clone(), v.clone());
        }
        self.servers.push(row);
    }

    /// `Err` when the section exists but isn't a table of servers.
    fn servers(&mut self, family: Family, source: &str, scope: Scope, section: Option<&Value>) -> Result<(), Reason> {
        let table = match section {
            None => return Ok(()),
            Some(v) => v.as_object().ok_or(Reason::UnexpectedShape)?,
        };
        if table.len() > MAX_PER_SOURCE || self.servers.len() + table.len() > MAX_SERVERS {
            return Err(Reason::ScanLimitReached);
        }
        // Validate the whole table before adding any entry, including project tables.
        for v in table.values() {
            validate_server_flags(v)?;
        }
        for (i, (label, v)) in table.iter().enumerate() {
            self.server(family, source, scope, label, i, v);
        }
        Ok(())
    }

    /// OpenCode stores MCP servers under `mcp.servers` (v2) or directly under
    /// `mcp` (v1), using `command: [...]` arrays and `environment` maps.
    fn opencode_servers(&mut self, source: &str, scope: Scope, section: Option<&Value>) -> Result<(), Reason> {
        let mcp = match section {
            None => return Ok(()),
            Some(v) => v.as_object().ok_or(Reason::UnexpectedShape)?,
        };
        // A file nearer to the project has more say.
        let say = u8::from(scope == Scope::Workspace) + u8::from(source.starts_with("opencode.workspace_dir"));
        let mut on = vec![];
        let mut entries: Vec<(&str, Value)> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();

        if let Some(servers_val) = mcp.get("servers") {
            let table = servers_val.as_object().ok_or(Reason::UnexpectedShape)?;
            for (label, v) in table {
                validate_server_flags(v)?;
                seen.insert(label.as_str());
                entries.push((label.as_str(), normalize_opencode_entry(v)));
            }
        }

        for (label, v) in mcp {
            if label == "servers" {
                continue;
            }
            if label == "timeout"
                && v.as_object().is_some_and(|o| !o.contains_key("type") && !o.contains_key("command") && !o.contains_key("url"))
            {
                continue;
            }
            validate_server_flags(v)?;
            // Legacy v1 allows `{ "enabled": bool }` overrides that only toggle an existing server.
            if v.as_object().is_some_and(|o| o.len() == 1 && o.get("enabled").is_some_and(Value::is_boolean)) {
                if v["enabled"] == true {
                    on.push((label.clone(), say));
                }
                continue;
            }
            if !seen.insert(label.as_str()) {
                return Err(Reason::DuplicateKey);
            }
            entries.push((label.as_str(), normalize_opencode_entry(v)));
        }

        if entries.len() > MAX_PER_SOURCE || self.servers.len() + entries.len() > MAX_SERVERS {
            return Err(Reason::ScanLimitReached);
        }
        for (i, (label, v)) in entries.into_iter().enumerate() {
            self.server(Family::Opencode, source, scope, label, i, &v);
            if let Some(row) = self.servers.last().filter(|s| !s.enabled) {
                self.opencode_off.push((label.to_string(), row.id.clone(), say));
            }
        }
        self.opencode_on.append(&mut on);
        Ok(())
    }

    /// Once every file is read: a tool switched off in one can be on in another.
    fn switch_on_opencode(&mut self) {
        for (label, id, say) in &self.opencode_off {
            if self.opencode_on.iter().any(|(l, s)| l == label && s >= say) {
                self.servers.iter_mut().filter(|s| s.id == *id).for_each(|s| s.enabled = true);
            }
        }
    }

    /// Zed stores MCP servers under `context_servers` in `settings.json`,
    /// supporting flat stdio (`command`/`args`/`env`), legacy nested
    /// `command: { path, args, env }`, remote `url`/`headers`/`oauth`, and
    /// extension `settings` entries.
    fn zed_servers(&mut self, source: &str, scope: Scope, section: Option<&Value>) -> Result<(), Reason> {
        let table = match section {
            None => return Ok(()),
            Some(v) => v.as_object().ok_or(Reason::UnexpectedShape)?,
        };
        if table.len() > MAX_PER_SOURCE || self.servers.len() + table.len() > MAX_SERVERS {
            return Err(Reason::ScanLimitReached);
        }
        for v in table.values() {
            validate_server_flags(v)?;
        }
        for (i, (label, v)) in table.iter().enumerate() {
            let entry = normalize_zed_entry(v);
            self.server(Family::Zed, source, scope, label, i, &entry);
        }
        Ok(())
    }

    fn setting(&mut self, s: &Source, profile: Option<&str>, key: &str, value: &str) {
        self.settings.push(Setting {
            confidence: Confidence::Measured,
            id: setting_id(s.family, s.key, s.scope, profile, key),
            family: s.family,
            source: s.key.into(),
            scope: s.scope,
            profile: profile.map(String::from),
            key: key.into(),
            value: value.into(),
        });
    }

    fn sends(&mut self, s: &Source, found: Vec<(String, &'static str)>) {
        for (key, value) in found {
            self.setting(s, None, &key, value);
        }
    }

    fn claude_settings(&mut self, s: &Source, m: &Map<String, Value>, plain: bool) -> Result<(), Reason> {
        let truth = |k: &str| match m.get(k) {
            None => Ok(false),
            Some(v) => v.as_bool().ok_or(Reason::UnexpectedShape),
        };
        if let Some(p) = m.get("permissions") {
            let p = p.as_object().ok_or(Reason::UnexpectedShape)?;
            if let Some(mode) = p.get("defaultMode") {
                self.setting(s, None, "permission_mode", known(mode, &["default", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions"]));
            }
            if p.get("disableBypassPermissionsMode").and_then(Value::as_str) == Some("disable") {
                self.setting(s, None, "disable_bypass", "disable");
            }
            for list in ["allow", "deny", "ask"] {
                let Some(rules) = p.get(list) else { continue };
                let mut matched = false;
                for rule in rules.as_array().ok_or(Reason::UnexpectedShape)? {
                    // Do not short-circuit after a match. The rest must also be strings.
                    let rule = rule.as_str().ok_or(Reason::UnexpectedShape)?.trim();
                    matched |= if list == "allow" { every_command(rule) } else { rule == "Bash" || rule.starts_with("Bash(") };
                }
                if matched {
                    match list {
                        "allow" => self.setting(s, None, "bash_allow", "every_command"),
                        "deny" => self.setting(s, None, "bash_deny", "present"),
                        _ => self.setting(s, None, "bash_ask", "present"),
                    }
                }
            }
        }
        if truth("enableAllProjectMcpServers")? {
            self.setting(s, None, "project_servers", "approved_automatically");
        }
        if truth("disableAllHooks")? {
            self.setting(s, None, "hooks", "all_disabled");
        }
        self.sends(s, sends::claude(m, plain, s.scope == Scope::Managed));
        Ok(())
    }

    fn codex(&mut self, s: &Source, m: &Map<String, Value>) -> Result<(), Reason> {
        let mut tables = vec![(None, m)];
        if let Some(p) = m.get("profiles") {
            let p = p.as_object().ok_or(Reason::UnexpectedShape)?;
            if p.len() > MAX_PER_SOURCE {
                return Err(Reason::ScanLimitReached);
            }
            for (i, (name, t)) in p.iter().enumerate() {
                let name = kept(name, i);
                tables.push((Some(name), t.as_object().ok_or(Reason::UnexpectedShape)?));
            }
        }
        for (profile, t) in tables {
            if let Some(v) = t.get("sandbox_mode") {
                self.setting(s, profile.as_deref(), "sandbox_mode", known(v, &["read-only", "workspace-write", "danger-full-access"]));
            }
            if let Some(v) = t.get("approval_policy") {
                self.setting(s, profile.as_deref(), "approval_policy", if v.is_object() { "granular" } else { known(v, &["untrusted", "on-failure", "on-request", "never"]) });
            }
        }
        self.sends(s, sends::codex(m));
        self.servers(s.family, s.key, s.scope, m.get("mcp_servers"))
    }
}

/// The name, or a numbered stand-in when it looks like a secret.
pub(crate) fn kept(name: &str, i: usize) -> String {
    servers::label(name).filter(|n| !n.contains(WITHHELD)).unwrap_or_else(|| format!("{WITHHELD} {}]", i + 1))
}

fn validate_server_flags(v: &Value) -> Result<(), Reason> {
    let flag = |key: &str| v.get(key).map(|v| v.as_bool().ok_or(Reason::UnexpectedShape)).transpose();
    if matches!((flag("enabled")?, flag("disabled")?), (Some(a), Some(b)) if a == b) {
        return Err(Reason::UnexpectedShape);
    }
    Ok(())
}

/// Normalizes an OpenCode MCP server entry into the standard shape `servers::read`
/// expects (`command` string + `args` array for `type: "local"`). Entries that
/// don't match OpenCode's documented shape are kept un-normalized so they stay
/// unknown rather than looking clean.
fn normalize_opencode_entry(v: &Value) -> Value {
    let Some(m) = v.as_object() else {
        return v.clone();
    };
    let mut out = m.clone();
    let kind = m.get("type").and_then(Value::as_str);
    if kind == Some("local") && !m.contains_key("url") && !m.contains_key("args") {
        match m.get("command") {
            Some(Value::Array(arr)) if !arr.is_empty() && arr.iter().all(Value::is_string) => {
                out.insert("command".into(), arr[0].clone());
                if arr.len() > 1 {
                    out.insert("args".into(), Value::Array(arr[1..].to_vec()));
                }
            }
            Some(Value::String(s)) => {
                // OpenCode requires `command` to be an array of strings; a bare string is not valid.
                out.insert("command".into(), Value::Array(vec![Value::String(s.clone())]));
            }
            _ => {}
        }
    } else if let Some(Value::String(s)) = m.get("command") {
        out.insert("command".into(), Value::Array(vec![Value::String(s.clone())]));
    }
    Value::Object(out)
}

/// Normalizes Zed's older nested `command: { path, args, env }` object form
/// into flat `command`/`args`/`env` while leaving current flat stdio, remote
/// HTTP, extension, and malformed entries intact.
fn normalize_zed_entry(v: &Value) -> Value {
    let Some(m) = v.as_object() else {
        return v.clone();
    };
    let Some(cmd_obj) = m.get("command").and_then(Value::as_object) else {
        return v.clone();
    };
    if m.contains_key("url") || m.contains_key("args") || m.contains_key("env") {
        return v.clone();
    }
    let Some(path) = cmd_obj.get("path").filter(|p| p.is_string()) else {
        return v.clone();
    };
    let mut out = m.clone();
    out.insert("command".into(), path.clone());
    if let Some(args) = cmd_obj.get("args") {
        out.insert("args".into(), args.clone());
    }
    if let Some(env) = cmd_obj.get("env") {
        out.insert("env".into(), env.clone());
    }
    Value::Object(out)
}

const MAX_PER_SOURCE: usize = 1000;
const MAX_SERVERS: usize = 5000;

fn known<'a>(v: &Value, set: &[&'a str]) -> &'a str {
    v.as_str().and_then(|v| set.iter().find(|k| **k == v).copied()).unwrap_or("unrecognised")
}

/// `Bash`, `Bash(*)` and the like: no limit on the command.
fn every_command(rule: &str) -> bool {
    let rule = rule.trim();
    rule == "Bash" || rule.strip_prefix("Bash(").and_then(|r| r.strip_suffix(')')).is_some_and(|r| matches!(r.trim(), "" | "*" | ":*" | "*:*" | "**"))
}

/// The files in the managed settings folder, merged the way Claude Code does it.
/// One unreadable file leaves the whole folder unread: any of them can overrule another.
fn dropins(reader: &Reader, root: &Path, plain: &mut bool) -> Result<Map<String, Value>, Miss> {
    let folder = Path::new("managed-settings.d");
    let names = reader.names(root, folder)?;
    let mut files = vec![];
    for name in names.iter().filter(|n| n.ends_with(".json") && !n.starts_with('.')) {
        let text = reader.text(root, &folder.join(name)).map_err(|m| if m == Miss::Absent { Miss::Refused(Reason::ChangedWhileReading) } else { m })?;
        let text = or_empty(text);
        *plain &= parse::is_plain_json(&text);
        files.push((name, parse::json(&text).map_err(Miss::Refused)?));
    }
    if files.is_empty() {
        return Err(Miss::Absent);
    }
    let all = |files: &[(&String, Map<String, Value>)]| {
        let mut merged = Map::new();
        files.iter().for_each(|(_, m)| merge(&mut merged, m.clone()));
        merged
    };
    let mut merged = all(&files);
    // The documentation says alphabetical, not what that means for capitals and
    // other alphabets. When it would change the answer, there isn't one.
    files.sort_by_cached_key(|(n, _)| n.to_lowercase().encode_utf16().collect::<Vec<_>>());
    if all(&files).get("env") != merged.get("env") {
        merged.insert("env".into(), Value::Null);
    }
    Ok(merged)
}

/// Claude Code reads an empty managed file as one with no settings.
fn or_empty(text: String) -> String {
    if text.trim().is_empty() { "{}".into() } else { text }
}

/// Groups merge, lists join and a later value replaces an earlier one. When the
/// two aren't the same kind of thing, what is left is a value nothing accepts.
fn merge(into: &mut Map<String, Value>, next: Map<String, Value>) {
    let grouped = |v: &Value| v.is_object() || v.is_array();
    for (key, new) in next {
        match (into.get_mut(&key), new) {
            (Some(Value::Object(old)), Value::Object(new)) => merge(old, new),
            (Some(Value::Array(old)), Value::Array(new)) => old.extend(new),
            (Some(old), new) => *old = if grouped(old) || grouped(&new) { Value::Null } else { new },
            (None, new) => {
                into.insert(key, new);
            }
        }
    }
}

pub fn scan(o: &Options) -> Snapshot {
    scan_with_raw(o).0
}

/// `Raw` is filled only for a folder on its own.
pub fn scan_with_raw(o: &Options) -> (Snapshot, Raw) {
    let reader = Reader::default();
    let mut rows = Rows { raw: o.folder_only.then(Raw::default), ..Rows::default() };
    let root_of = |scope: Scope| match scope {
        Scope::User => Some(o.home.as_path()),
        Scope::Managed => Some(o.managed_root.as_path()),
        Scope::Workspace => o.workspace.as_deref(),
    };

    let workspace_is_home = !o.folder_only && o.workspace.as_ref() == Some(&o.home);
    let manifest = all();
    for s in manifest.iter().filter(|s| !o.folder_only || s.scope == Scope::Workspace) {
        let rel = s.rel.to_string_lossy().into_owned();
        let place = shown(s.scope, &rel);
        if workspace_is_home && overlaps_home(s, &manifest) {
            rows.cover(s.key, Some(s.family), s.scope, place, Status::OutOfScope, Some(Reason::SameFileAsHome));
            continue;
        }
        let Some(root) = root_of(s.scope) else {
            rows.cover(s.key, Some(s.family), s.scope, place, Status::OutOfScope, Some(Reason::WorkspaceNotSelected));
            continue;
        };
        let mut plain = true;
        let parsed = if s.key == MANAGED_DROPINS { dropins(&reader, root, &mut plain) } else { reader.text(root, &s.rel).and_then(|t| {
            let t = if s.key == MANAGED_SETTINGS { or_empty(t) } else { t };
            plain = s.shape != Shape::ClaudeSettings || parse::is_plain_json(&t);
            // To VS Code and Zed, a settings file with nothing but comments has no settings.
            let t = if matches!(s.shape, Shape::VsCodeSettings | Shape::Zed) && parse::without_comments(&t).trim().is_empty() { "{}".into() } else { t };
            if s.shape == Shape::CodexToml { parse::toml(&t) } else { parse::json(&t) }.map_err(Miss::Refused)
        }) };
        if let (Some(raw), Ok(m)) = (&mut rows.raw, &parsed) {
            raw.files.insert(s.key.into(), m.clone());
        }
        let state = s.shape == Shape::ClaudeState;
        let result = match &parsed {
            Err(Miss::Absent) => Err(None),
            Err(Miss::Refused(r)) => Err(Some(*r)),
            Ok(m) => match s.shape {
                Shape::ClaudeState => rows.servers(s.family, s.key, s.scope, m.get("mcpServers")),
                Shape::McpServers => section(m, "mcpServers", "servers").and_then(|t| rows.servers(s.family, s.key, s.scope, t)),
                Shape::VsCode => section(m, "servers", "mcpServers").and_then(|t| rows.servers(s.family, s.key, s.scope, t)),
                Shape::VsCodeSettings => {
                    rows.sends(s, sends::vs_code(m));
                    Ok(())
                }
                Shape::GeminiSettings => {
                    rows.sends(s, sends::gemini(m));
                    rows.servers(s.family, s.key, s.scope, m.get("mcpServers"))
                }
                Shape::ClaudeSettings => rows.claude_settings(s, m, plain),
                Shape::CodexToml => rows.codex(s, m),
                Shape::Opencode => rows.opencode_servers(s.key, s.scope, m.get("mcp")),
                Shape::Zed => rows.zed_servers(s.key, s.scope, m.get("context_servers")),
            }
            .map_err(Some),
        };
        let outcome = |r: &Result<(), Option<Reason>>| match r {
            Ok(()) => (Status::Checked, None),
            Err(None) => (Status::Absent, None),
            Err(r) => (Status::Unavailable, *r),
        };
        let (status, reason) = outcome(&result);
        if status == Status::Unavailable {
            // A half-understood file must not look like a complete one.
            rows.servers.retain(|x| x.source != s.key);
            rows.settings.retain(|x| x.source != s.key);
        }
        rows.cover(s.key, Some(s.family), s.scope, place.clone(), status, reason);

        if state {
            let place = format!("{place} (entry for <workspace>)");
            let Some(ws) = &o.workspace else {
                rows.cover(CLAUDE_PROJECT, Some(s.family), Scope::Workspace, place, Status::OutOfScope, Some(Reason::WorkspaceNotSelected));
                continue;
            };
            let result = match &parsed {
                Err(Miss::Absent) => Err(None),
                Err(Miss::Refused(r)) => Err(Some(*r)),
                Ok(m) => match m.get("projects").map(Value::as_object) {
                    None => Err(None),
                    Some(None) => Err(Some(Reason::UnexpectedShape)),
                    Some(Some(p)) => match p.get(&*ws.to_string_lossy()) {
                        None => Err(None),
                        Some(Value::Object(e)) => rows.servers(s.family, CLAUDE_PROJECT, Scope::Workspace, e.get("mcpServers")).map_err(Some),
                        Some(_) => Err(Some(Reason::UnexpectedShape)),
                    },
                },
            };
            let (status, reason) = outcome(&result);
            rows.cover(CLAUDE_PROJECT, Some(s.family), Scope::Workspace, place, status, reason);
        }
    }
    for (var, family) in &o.moved {
        rows.cover(&format!("{}.location", name_of(family)), None, Scope::User, format!("the folder set in {var}"), Status::Unavailable, Some(Reason::LocationOverride));
    }

    rows.switch_on_opencode();
    if !o.folder_only {
        credentials(o, &reader, &mut rows);
    }
    let programs: Vec<Program> = PROGRAMS.iter().filter(|_| !o.folder_only).map(|(family, name)| Program { confidence: Confidence::Measured, family: *family, found: if installed(o, name) { Found::Yes } else { Found::NotInSearchedFolders } }).collect();

    rows.servers.sort_by(|a, b| (a.family, &a.source, &a.label, &a.id).cmp(&(b.family, &b.source, &b.label, &b.id)));
    rows.settings.sort_by(|a, b| (a.family, &a.source, &a.profile, &a.key).cmp(&(b.family, &b.source, &b.profile, &b.key)));
    let derived = rules::derive(&rows.coverage, &programs, &rows.servers, &rows.settings, &rows.credentials);
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() }.to_string();
    let ws = o.workspace.as_ref().map(|w| format!("folder:{}", w.to_string_lossy())).unwrap_or_default();
    let raw = rows.raw.take().unwrap_or_default();
    let snapshot = Snapshot {
        header: Header {
            schema: SCAN_SCHEMA.into(),
            scanner_version: VERSION.into(),
            ruleset_version: RULESET.into(),
            identity_version: IDENTITY.into(),
            observed_at: o.now.clone(),
            platform: std::env::consts::OS.into(),
            workspace_selected: o.workspace.is_some(),
            workspace_is_home,
            scope_key: digest("reach.scope.1", &[&uid, &o.home.to_string_lossy(), &ws]),
        },
        coverage: rows.coverage,
        programs,
        servers: rows.servers,
        settings: rows.settings,
        credentials: rows.credentials,
        derived,
    };
    (snapshot, raw)
}

/// The tools under the heading this agent reads. Some editors use the other one,
/// and Visual Studio reads it from a project's `.mcp.json`. So tools listed only
/// there can still run, and the file must not look checked.
fn section<'a>(file: &'a Map<String, Value>, read: &str, other: &str) -> Result<Option<&'a Value>, Reason> {
    let here = file.get(read);
    let seen = match file.get(other) {
        None | Some(Value::Null) => true,
        Some(Value::Object(t)) => t.iter().all(|(name, v)| here.and_then(|h| h.get(name)) == Some(v)),
        Some(_) => false,
    };
    if seen { Ok(here) } else { Err(Reason::OtherSection) }
}

fn credentials(o: &Options, reader: &Reader, rows: &mut Rows) {
    let add = |rows: &mut Rows, root: &Path, scope: Scope, source: &str, kind: &str, rel: &str, i: usize| -> Result<(), Reason> {
        match reader.candidate(root, Path::new(rel)) {
            Err(Miss::Absent) => Ok(()),
            Err(Miss::Refused(r)) => Err(r),
            Ok(c) => {
                let folder = rel.rsplit_once('/').map(|(f, _)| format!("{f}/")).unwrap_or_default();
                let name = rel.rsplit('/').next().unwrap_or(rel);
                let location = shown(scope, &format!("{folder}{}", kept(name, i)));
                rows.credentials.push(Credential {
                    confidence: Confidence::Measured,
                    id: credential_id(scope, &location),
                    source: source.into(),
                    kind: kind.into(),
                    location,
                    scope,
                    entry: c.entry,
                    account_can_read: c.account_can_read,
                    others_have_read_bits: c.others_have_read_bits,
                });
                Ok(())
            }
        }
    };
    for (kind, rel) in CREDENTIALS {
        let source = format!("credentials.{rel}");
        let before = rows.credentials.len();
        let r = add(rows, &o.home, Scope::User, &source, kind, rel, 0);
        let status = if r.is_err() { Status::Unavailable } else if rows.credentials.len() > before { Status::Checked } else { Status::Absent };
        rows.cover(&source, None, Scope::User, shown(Scope::User, rel), status, r.err());
    }
    let listed = |rows: &mut Rows, root: Option<&Path>, scope: Scope, source: &str, kind: &str, folder: &str, pattern: &str, want: fn(&str) -> bool| {
        let place = shown(scope, pattern);
        let Some(root) = root else { return rows.cover(source, None, scope, place, Status::OutOfScope, Some(Reason::WorkspaceNotSelected)) };
        let (status, reason) = match reader.names(root, Path::new(folder)) {
            Err(Miss::Absent) => (Status::Absent, None),
            Err(Miss::Refused(r)) => (Status::Unavailable, Some(r)),
            Ok(names) => {
                let mut failed = None;
                for (i, n) in names.iter().filter(|n| want(n)).enumerate() {
                    let rel = if folder == "." { n.clone() } else { format!("{folder}/{n}") };
                    failed = add(rows, root, scope, source, kind, &rel, i).err().or(failed);
                }
                (if failed.is_some() { Status::Unavailable } else { Status::Checked }, failed)
            }
        };
        rows.cover(source, None, scope, place, status, reason);
    };
    listed(rows, Some(&o.home), Scope::User, "credentials.ssh", "ssh", ".ssh", ".ssh/id_*, *.pem, *.key", is_ssh_key_name);
    listed(rows, o.workspace.as_deref(), Scope::Workspace, "credentials.workspace_env", "env", ".", ".env, .env.*", is_env_name);
}

/// A runnable file with the agent's name in a known folder. Never run.
fn installed(o: &Options, name: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |p: PathBuf| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    if o.program_dirs.iter().any(|d| runnable(d.join(name))) {
        return true;
    }
    PROGRAM_DIRS.iter().any(|d| match d.split_once("/*/") {
        None => runnable(o.home.join(d).join(name)),
        Some((versions, bin)) => std::fs::read_dir(o.home.join(versions)).is_ok_and(|l| l.flatten().take(64).any(|v| runnable(v.path().join(bin).join(name)))),
    })
}

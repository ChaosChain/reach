//! Every sentence about a finding. Built from fixed templates and escaped
//! names. Nothing here is taken from a snapshot as ready-made text.
use crate::model::*;
use crate::rules::{bypass_blocked, Item};
use crate::servers::is_loopback;

/// Characters that act on a screen or can't be seen.
pub fn hidden(c: char) -> bool {
    c.is_control() || matches!(c as u32, 0xAD | 0x61C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0xE0000..=0xE0FFF)
}

/// Makes a name safe to print: control, direction-changing and invisible
/// characters are written out instead of sent to the screen.
pub fn plain(s: &str) -> String {
    let out = visible(s);
    if out.chars().count() > 60 { out.chars().take(59).chain(['…']).collect() } else { out }
}
/// The same, at full length.
pub fn visible(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if hidden(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

pub fn family(f: Family) -> &'static str {
    match f {
        Family::ClaudeCode => "Claude Code",
        Family::Codex => "Codex",
        Family::Cursor => "Cursor",
        Family::VsCode => "VS Code",
        Family::GeminiCli => "Gemini CLI",
        Family::ClaudeDesktop => "Claude Desktop",
        Family::Cline => "Cline",
        Family::Windsurf => "Windsurf",
        Family::Opencode => "OpenCode",
        Family::Zed => "Zed",
    }
}

pub fn number(n: usize) -> String {
    const W: [&str; 13] = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"];
    W.get(n).map_or_else(|| n.to_string(), |w| w.to_string())
}
pub fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn reason(r: Reason) -> &'static str {
    match r {
        Reason::SameFileAsHome => "same file as the home check",
        Reason::WorkspaceNotSelected => "no folder selected",
        Reason::ConfigUnreadable => "it couldn’t be opened",
        Reason::PermissionDenied => "your account isn’t allowed to read it",
        Reason::InvalidConfig => "its format has an error or isn’t supported",
        Reason::UnexpectedShape => "a section isn’t in the expected form",
        Reason::DuplicateKey => "it sets the same name twice",
        Reason::SymlinkSkipped => "Reach couldn’t safely check this link",
        Reason::HardLinkSkipped => "the same file also exists under another name",
        Reason::NotARegularFile => "it isn’t a regular file",
        Reason::ScanLimitReached => "it’s over the size limit",
        Reason::ChangedWhileReading => "it changed during the scan",
        Reason::LocationOverride => "Reach only checks the usual folder",
        Reason::OtherSection => "it lists tools under a heading this agent doesn’t read",
    }
}

pub fn server_name(s: &Server) -> String {
    s.label.as_deref().map(plain).unwrap_or_else(|| "unnamed".into())
}

pub fn credential_kind(kind: &str) -> &'static str {
    match kind {
        "aws" => "AWS keys",
        "aws_config" => "AWS settings",
        "aws_sso" => "AWS sign-in",
        "github_cli" => "GitHub CLI",
        "kubernetes" => "Kubernetes",
        "google_cloud" => "Google Cloud",
        "azure" => "Azure",
        "docker" => "Docker",
        "npm" => "npm",
        "pypi" => "PyPI",
        "netrc" => "netrc",
        "git" => "Git passwords",
        "claude_code" => "Claude Code sign-in",
        "codex" => "Codex sign-in",
        "ssh" => "SSH keys",
        "env" => ".env files",
        _ => "other",
    }
}

pub fn starts(s: &Server) -> String {
    let pkg = |kind: &str| s.package.as_deref().map_or(format!("a package from {kind}"), |p| format!("{} from {kind}", plain(p)));
    match s.runs {
        Runs::Npm => pkg("npm"),
        Runs::Pypi => pkg("PyPI"),
        Runs::Docker => s.package.as_deref().map_or("a Docker image".into(), |p| format!("the Docker image {}", plain(p))),
        Runs::Program => "a program on this computer".into(),
        Runs::Unknown => "something Reach couldn’t identify".into(),
        Runs::Remote => {
            let host = s.host.as_deref().map(plain).unwrap_or_else(|| "an address Reach couldn’t read".into());
            if s.host.as_deref().is_some_and(is_loopback) { format!("a service on this computer ({host})") } else { format!("a remote service at {host}") }
        }
    }
}

pub struct Story {
    pub title: String,
    /// Where the setting lives.
    pub place: String,
    pub found: String,
    pub matters: String,
    pub change: String,
    pub limit: String,
}

fn place(s: &Snapshot, source: &str, profile: Option<&str>) -> String {
    let c = s.coverage.iter().find(|c| c.source == source);
    let mut out = match c {
        Some(c) => match c.family {
            Some(f) => format!("{} · {}", family(f), plain_path(&c.location)),
            None => plain_path(&c.location),
        },
        None => "unknown".into(),
    };
    if let Some(p) = profile {
        out.push_str(&format!(" · profile {}", plain(p)));
    }
    out
}
/// Paths may be longer than a name, and still need escaping.
pub fn plain_path(p: &str) -> String {
    p.split('/').map(plain).collect::<Vec<_>>().join("/")
}

/// What couldn't be judged, and why.
pub fn gap(snap: &Snapshot, g: &Gap) -> (String, String) {
    let at = |source: &str, profile: Option<&str>| place(snap, source, profile);
    if let Some(s) = snap.server(&g.subject) {
        let what = match g.kind {
            GapKind::Version => ("whether it can change version", "Reach couldn’t tell what it starts"),
            GapKind::Address => ("whether its connection is encrypted", "Reach couldn’t read its address"),
            _ => ("whether a secret is written in its settings", "Reach couldn’t tell from the setting"),
        };
        return (format!("the {} tool, {} ({})", server_name(s), what.0, at(&s.source, None)), what.1.into());
    }
    let s = snap.setting(&g.subject);
    let key = s.map(|s| s.key.clone()).unwrap_or_default();
    (format!("{} ({})", key, at(&g.source, s.and_then(|s| s.profile.as_deref()))), "Reach doesn’t recognise its value".into())
}

pub fn fields(s: &Server) -> String {
    s.literal_in.iter().map(|f| plain(f)).collect::<Vec<_>>().join(", ")
}
const PIN_FIX: &str = "Choose a version you trust and name it exactly";
const SECRET_FIX: &str = "Move the secret out of the file, into an environment variable or a secret store. If the file was ever shared or committed, replace the secret too";

/// A profile only applies when it's chosen.
fn with_profile(s: &Setting, what: &str) -> String {
    s.profile.as_deref().map_or(format!("{what}."), |p| format!("{what} when it uses the {} profile.", plain(p)))
}

pub fn finding(snap: &Snapshot, f: &Finding) -> Story {
    let story = |place, title: String, found: String, matters: &str, change: String, limit: &str| Story { title, place, found, matters: matters.into(), change, limit: limit.into() };
    if let Some(s) = snap.server(&f.subject) {
        let (n, at) = (server_name(s), place(snap, &s.source, None));
        let exact = match s.runs {
            Runs::Docker => format!("{PIN_FIX}, using the image’s @sha256 digest."),
            _ => format!("{PIN_FIX}, for example {}{}1.2.3.", s.package.as_deref().map(plain).unwrap_or_else(|| "package".into()), if s.runs == Runs::Pypi { "==" } else { "@" }),
        };
        return match f.rule {
            Rule::McpInlineSecret => story(at, format!("The {n} tool has a secret written in its settings."), format!("Found in: {}. Reach doesn’t show or keep the value.", fields(s)), "Anything that can read this file can read the secret.", format!("{SECRET_FIX}."), "Reach recognises secrets by their name and shape. It didn’t test whether this one works."),
            Rule::McpHttp => story(at, format!("The {n} tool connects without encryption."), format!("Its address starts with http:// ({}).", s.host.as_deref().map(plain).unwrap_or_else(|| "host not readable".into())), "What the agent sends to this tool, and what it gets back, can be read or changed on the way.", "Check whether the service supports https://, and use that address.".into(), "Reach didn’t connect to it. A private network or VPN may already protect the connection."),
            _ => story(at, format!("The {n} tool can change version by itself."), format!("It starts {}, with no exact version.", starts(s)), "A new release can run the next time the tool starts, without you choosing it.", exact, "This doesn’t mean the package is unsafe. Reach didn’t look it up."),
        };
    }
    if let Some(s) = snap.setting(&f.subject) {
        let at = place(snap, &s.source, s.profile.as_deref());
        let other = "Another settings file or a command-line option can change what happens in a session.";
        return match f.rule {
            Rule::ClaudeBypass if bypass_blocked(&snap.settings) => story(at, "Claude Code is set to skip permission prompts, but a managed setting blocks it.".into(), "permissions.defaultMode is bypassPermissions. The managed settings turn that mode off.".into(), "The block holds for as long as the managed setting stays in place.", "Set permissions.defaultMode to \"default\" so the file matches what happens.".into(), other),
            Rule::ClaudeBypass => story(at, "Claude Code starts without asking before it acts.".into(), "permissions.defaultMode is bypassPermissions.".into(), "Commands, edits and tools run with no prompt.", "Set permissions.defaultMode to \"default\" or \"acceptEdits\".".into(), other),
            Rule::ClaudeShell => story(at, match crate::rules::bash_restrictions(&snap.settings) {
                Some(other) => format!("Claude Code has a broad Bash allow rule and {other} for Bash."),
                None => "Claude Code settings include a broad Bash allow rule.".into(),
            }, "permissions.allow includes Bash with no limit.".into(), "A shell command can do anything your account can do, including reading your keys.", "Replace it with the commands the project needs, for example Bash(npm test).".into(), "A deny rule or Claude Code’s sandbox can still limit this."),
            Rule::ClaudeAutoMcp => story(at, "Claude Code starts a project’s own tools without asking.".into(), "enableAllProjectMcpServers is on.".into(), "Opening a project you didn’t write can start programs it chose.", "Remove enableAllProjectMcpServers, and approve each project’s tools when asked.".into(), other),
            Rule::ClaudeHooksDisabled => story(at, "Claude Code’s hooks are turned off.".into(), "disableAllHooks is on.".into(), "Any check you run through a hook, including a security check, won’t run.", "Remove disableAllHooks if you rely on any hook.".into(), other),
            Rule::CodexFullAccess => story(at, with_profile(s, "Codex runs commands outside its sandbox"), "sandbox_mode is danger-full-access.".into(), "Commands can change any file your account can change, and use the network.", "Set sandbox_mode to \"workspace-write\" or \"read-only\".".into(), "A command-line option can change this for one session."),
            _ => story(at, with_profile(s, "Codex never asks before it acts"), "approval_policy is never.".into(), "Nothing pauses for you to check. The sandbox, if it’s on, still applies.", "Set approval_policy to \"on-request\" if you want to be asked.".into(), "A command-line option can change this for one session."),
        };
    }
    let (location, kind) = snap.credential(&f.subject).map(|c| (plain_path(&c.location), credential_kind(&c.kind))).unwrap_or(("this file".into(), "credentials"));
    story(kind.into(), format!("Other accounts on this computer may be able to read {location}."), "The file’s permissions let its group or everyone read it.".into(), "Keys are usually kept in this file.", "If only you use it, allow only your account to read it (mode 600).".into(), "A folder above it may still keep others out. Reach didn’t open the file.")
}

pub fn item(snap: &Snapshot, it: &Item) -> Story {
    let g = match it {
        Item::One(f) => return finding(snap, f),
        Item::Pair(g) => g,
    };
    let parts: Vec<Story> = g.findings.iter().filter_map(|id| snap.finding(id)).map(|f| finding(snap, f)).collect();
    let subject = g.findings.first().and_then(|id| snap.finding(id)).and_then(|f| snap.server(&f.subject));
    let n = subject.map(server_name).unwrap_or_default();
    let secret = subject.map(fields).unwrap_or_default();
    let (title, matters, change) = match g.kind {
        GroupKind::SecretWithMutablePackage => (
            format!("The {n} tool could run a different version with your secret."),
            format!("The package has no fixed version, and its settings include a secret ({secret}). A new release would get that secret the next time the tool starts."),
            "Choose a version you trust, and move the secret out of the file.".to_string(),
        ),
        GroupKind::SecretOverHttp => (
            format!("The {n} tool is set to send a secret without encryption."),
            format!("Its address starts with http://, and its settings include a secret ({secret}). Anyone on the way could read it."),
            "Use an https:// address, then replace the secret and move it out of the file.".to_string(),
        ),
        GroupKind::CodexWithoutLimits => (
            g.findings.first().and_then(|id| snap.finding(id)).and_then(|f| snap.setting(&f.subject)).map(|s| with_profile(s, "Codex can run any command without asking")).unwrap_or_default(),
            "The sandbox is off and Codex never asks for approval. Nothing in these settings stops a command.".to_string(),
            "Turn the sandbox back on first: set sandbox_mode to \"workspace-write\".".to_string(),
        ),
    };
    Story {
        title,
        place: parts.first().map(|p| p.place.clone()).unwrap_or_default(),
        found: parts.iter().map(|p| p.found.as_str()).collect::<Vec<_>>().join(" "),
        matters,
        change,
        limit: parts.last().map(|p| p.limit.clone()).unwrap_or_default(),
    }
}

/// What one agent sends home, in words. `turn_off` is where and what to write.
pub struct SendsStory {
    pub what: &'static str,
    pub state: String,
    pub detail: String,
    pub decided: Option<String>,
    pub turn_off: Option<(String, &'static str)>,
    pub note: &'static str,
}

const CODEX_SENDS: &str = "Anonymous usage and health data. OpenAI says it doesn’t identify you.";
const CODEX_NOTE: &str = "This doesn’t stop an OpenTelemetry export you set up yourself.";

pub fn sends(snap: &Snapshot, x: &Sends) -> SendsStory {
    let from = x.source.as_deref().and_then(|s| snap.coverage.iter().find(|c| c.source == s));
    let at = from.map(|c| plain_path(&c.location)).unwrap_or_default();
    let here = from.is_some_and(|c| c.scope == Scope::Workspace);
    let key = x.key.as_deref().map(plain).unwrap_or_default();
    let (what, detail, write, (part, file), note) = match (x.family, x.data) {
        (Family::ClaudeCode, Data::UsageData) => (
            "usage data",
            "How Claude Code runs and which features you use. Anthropic says this never includes your code, prompts or file paths.",
            r#""DISABLE_TELEMETRY": "1""#,
            ("under “env” in ", "~/.claude/settings.json"),
            "Features that Claude Code turns on remotely also stop, and Remote Control may not work.",
        ),
        (Family::ClaudeCode, Data::ErrorReports) => (
            "error reports",
            "Errors inside Claude Code. Anthropic says these are sent only for Pro, Max and Ultra sign-ins, with known secrets and file paths taken out first.",
            r#""DISABLE_ERROR_REPORTING": "1""#,
            ("under “env” in ", "~/.claude/settings.json"),
            "",
        ),
        // The table is there already, and a second one would break the file.
        (Family::Codex, _) if x.key.as_deref() == Some("analytics.enabled") => (
            "usage data",
            CODEX_SENDS,
            "enabled = false",
            ("under “[analytics]” in ", "~/.codex/config.toml"),
            CODEX_NOTE,
        ),
        (Family::Codex, _) => (
            "usage data",
            CODEX_SENDS,
            "[analytics]\nenabled = false",
            ("in ", "~/.codex/config.toml"),
            CODEX_NOTE,
        ),
        (Family::GeminiCli, _) => (
            "usage data",
            "Which tools ran, for how long, and which model was used. Google says this never includes your prompts, answers or files.",
            r#""usageStatisticsEnabled": false"#,
            ("under “privacy” in ", "~/.gemini/settings.json"),
            "",
        ),
        (_, Data::UsageData) => (
            "usage data",
            "How VS Code, and the extensions that follow its setting, are used.",
            r#""telemetry.telemetryLevel": "off""#,
            ("in ", "your VS Code user settings (settings.json)"),
            "Microsoft says some extensions may not follow this setting.",
        ),
        (_, Data::ErrorReports) => (
            "crash and error reports",
            "Crashes and errors in VS Code, and in the extensions that follow its setting.",
            r#""telemetry.telemetryLevel": "off""#,
            ("in ", "your VS Code user settings (settings.json)"),
            "Microsoft says some extensions may not follow this setting.",
        ),
    };
    let state = match x.state {
        Sending::Off => "turned off",
        Sending::OffByDefault => "off by default with your cloud provider",
        Sending::On => "turned on",
        Sending::CrashReportsOnly => "only crash reports are on",
        Sending::NotTurnedOff => "not turned off",
        Sending::Unknown => "not known",
    };
    let decided = match (x.unsure, x.state) {
        (Some(Unsure::FileNotRead), _) => Some(format!("Reach couldn’t read {at}, which could change this.")),
        (Some(Unsure::FolderMoved), _) => Some("An environment setting moved this agent’s folder, and Reach only checks the usual one.".into()),
        (Some(Unsure::NotPlainJson), _) => Some(format!("{at} has a comment or an extra comma. Claude Code doesn’t accept those, so fix that first.")),
        (Some(Unsure::ValueNotRecognised), _) if key == "telemetry" => Some(format!("“telemetry” is written as a group in {at}, and Reach can’t tell what VS Code makes of that. Remove the group first.")),
        (Some(Unsure::ValueNotRecognised), _) => Some(format!("Reach doesn’t recognise the value of {key} in {at}.")),
        (None, Sending::NotTurnedOff) if from.is_none() => None,
        (None, Sending::NotTurnedOff) => Some(format!("{key} in {at} leaves it on.")),
        (None, _) => Some(format!("Set by {key} in {at}.{}", if here { " It counts only in this folder, once the agent trusts it." } else { "" })),
    };
    let off = matches!(x.state, Sending::Off | Sending::OffByDefault);
    // Say where a change would count: the file that decides now, if it isn't yours alone.
    let managed = from.is_some_and(|c| c.scope == Scope::Managed);
    let turn_off = match (off || matches!(x.unsure, Some(Unsure::FolderMoved | Unsure::NotPlainJson)), managed, here) {
        (true, ..) => None,
        (_, true, _) => None,
        (_, _, true) => Some((format!("{part}{at}"), write)),
        _ => Some((format!("{part}{file}"), write)),
    };
    let decided = if managed && !off { decided.map(|d| format!("{d} Only an administrator can change that file.")) } else { decided };
    SendsStory {
        what,
        state: format!("{state}{}", if here && x.unsure.is_none() { " in this folder" } else { "" }),
        detail: detail.into(),
        decided,
        note: if turn_off.is_some() { note } else { "" },
        turn_off,
    }
}

/// One stored setting, for a list of changes.
pub fn setting(key: &str, value: Option<&str>) -> String {
    match (key, value) {
        (crate::sends::FORMAT, None) => "plain JSON".into(),
        (crate::sends::FORMAT, _) => "has comments or extra commas".into(),
        (_, None) => format!("{key} not set"),
        (_, Some(crate::sends::UNCLEAR)) => format!("{key} not recognised"),
        (_, Some(v)) => format!("{key} {v}"),
    }
}

/// One line for each agent: `usage data and error reports: not turned off`.
pub fn sends_lines(snap: &Snapshot) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, Vec<SendsStory>)> = vec![];
    for x in &snap.derived.sends {
        let name = family(x.family);
        match out.last_mut().filter(|(n, _)| *n == name) {
            Some((_, l)) => l.push(sends(snap, x)),
            None => out.push((name, vec![sends(snap, x)])),
        }
    }
    out.into_iter()
        .map(|(name, l)| {
            let line = match l.as_slice() {
                [a, b] if a.state == b.state => format!("{} and {}: {}", a.what, b.what, a.state),
                l => l.iter().map(|s| format!("{}: {}", s.what, s.state)).collect::<Vec<_>>().join(" · "),
            };
            (name, line)
        })
        .collect()
}

/// What these settings can't settle, whatever they say.
pub const SENDS_LIMITS: [&str; 4] = [
    "Your prompts, and what an agent reads to answer them, still go to the company that runs its model. These settings don’t change that.",
    "Reach reads settings. It doesn’t watch what is sent, and it can’t see data an agent sends without a setting for it.",
    "It covers only the settings named here. Feedback, surveys and other requests have their own settings, which Reach doesn’t check.",
    "Your shell, a command-line option or an administrator’s settings elsewhere can also change these. So can a mistake in a settings file, if the agent ignores the file because of it.",
];

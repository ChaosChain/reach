//! The private snapshot. Rows are what was read; everything under `Derived`
//! is computed from the rows, so a loaded snapshot can be checked against
//! itself. Snapshots are unsigned: they describe a scan, they do not prove one.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCAN_SCHEMA: &str = "worldline.reach.scan.v2";
pub const RULESET: &str = "4";
pub const IDENTITY: &str = "1";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! closed {
    ($(#[$m:meta])* $name:ident { $($v:ident),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($v),+ }
    };
}

closed!(Family { ClaudeCode, Codex, Cursor, VsCode, GeminiCli, ClaudeDesktop, Cline, Windsurf, Opencode, Zed });
closed!(Scope { User, Managed, Workspace });
closed!(Status { Checked, Absent, OutOfScope, Unavailable });
closed!(Reason {
    WorkspaceNotSelected, SameFileAsHome, ConfigUnreadable, PermissionDenied, InvalidConfig, UnexpectedShape, DuplicateKey,
    SymlinkSkipped, HardLinkSkipped, NotARegularFile, ScanLimitReached, ChangedWhileReading, LocationOverride,
    OtherSection,
});
closed!(Entry { File, Directory, Link, Other });
closed!(Runs { Npm, Pypi, Docker, Program, Remote, Unknown });
closed!(Pin { Fixed, Mutable, NotApplicable, Unknown });
closed!(Secret { None, Reference, Literal, Unclear });
// What Reach couldn't tell about one tool or setting.
closed!(GapKind { Version, Address, Secret, Setting });
closed!(Scheme { Http, Https, Other, Unknown });
closed!(Found { Yes, NotInSearchedFolders, NotChecked });
closed!(Priority { High, Review });
closed!(Confidence { Measured, Derived, Heuristic });
closed!(HostKind { Configured, Possible });
closed!(Data { UsageData, ErrorReports });
closed!(Sending { Off, OffByDefault, On, CrashReportsOnly, NotTurnedOff, Unknown });
// Why Reach can't say.
closed!(Unsure { FileNotRead, FolderMoved, NotPlainJson, ValueNotRecognised });
closed!(GroupKind { SecretWithMutablePackage, SecretOverHttp, CodexWithoutLimits });

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Rule {
    #[serde(rename = "claude.auto_mcp")]
    ClaudeAutoMcp,
    #[serde(rename = "claude.bypass")]
    ClaudeBypass,
    #[serde(rename = "claude.hooks_disabled")]
    ClaudeHooksDisabled,
    #[serde(rename = "claude.shell")]
    ClaudeShell,
    #[serde(rename = "codex.full_access")]
    CodexFullAccess,
    #[serde(rename = "codex.no_approval")]
    CodexNoApproval,
    #[serde(rename = "credential.broad_mode")]
    CredentialBroadMode,
    #[serde(rename = "mcp.http")]
    McpHttp,
    #[serde(rename = "mcp.inline_secret")]
    McpInlineSecret,
    #[serde(rename = "mcp.unpinned")]
    McpUnpinned,
}

impl Rule {
    pub fn id(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub schema: String,
    pub scanner_version: String,
    pub ruleset_version: String,
    pub identity_version: String,
    pub observed_at: String,
    pub platform: String,
    pub workspace_selected: bool,
    pub workspace_is_home: bool,
    /// Tells two scans of the same account and folder apart from any others.
    /// Private: it is derived from the account and folder path.
    pub scope_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub confidence: Confidence,
    pub source: String,
    pub family: Option<Family>,
    pub scope: Scope,
    pub location: String,
    pub status: Status,
    pub reason: Option<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub confidence: Confidence,
    pub family: Family,
    pub found: Found,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub confidence: Confidence,
    pub id: String,
    pub family: Family,
    pub source: String,
    pub scope: Scope,
    /// `None` when the name looks like a secret or is too long to be a name.
    pub label: Option<String>,
    pub runs: Runs,
    pub package: Option<String>,
    pub pin: Pin,
    pub scheme: Option<Scheme>,
    pub host: Option<String>,
    pub secret: Secret,
    /// Names of the settings that hold a literal secret. Never a value.
    pub literal_in: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub confidence: Confidence,
    pub id: String,
    pub family: Family,
    pub source: String,
    pub scope: Scope,
    pub profile: Option<String>,
    pub key: String,
    /// One of a fixed set of values, or `unrecognised`.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub confidence: Confidence,
    pub id: String,
    pub source: String,
    pub kind: String,
    pub location: String,
    pub scope: Scope,
    pub entry: Entry,
    /// Whether this account may read it. Nothing here was opened.
    pub account_can_read: Option<bool>,
    pub others_have_read_bits: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub host: String,
    pub kind: HostKind,
    pub confidence: Confidence,
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub rule: Rule,
    pub subject: String,
    pub source: String,
    pub priority: Priority,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub kind: GroupKind,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Totals {
    pub agent_configs: usize,
    pub mcp_entries: usize,
    pub findings: usize,
    pub incomplete_checks: usize,
}

/// One thing Reach saw but couldn't judge. Counts as an unfinished check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub subject: String,
    pub source: String,
    pub kind: GapKind,
}
impl GapKind {
    /// Whether this leaves the rule without an answer.
    pub fn hides(self, rule: Rule) -> bool {
        match self {
            GapKind::Version => rule == Rule::McpUnpinned,
            GapKind::Address => rule == Rule::McpHttp,
            GapKind::Secret => rule == Rule::McpInlineSecret,
            GapKind::Setting => true,
        }
    }
}

/// What one agent's settings say about one kind of data it sends its maker.
/// Not a finding, and never proof that anything was or wasn't sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sends {
    pub family: Family,
    pub data: Data,
    pub state: Sending,
    /// The file and setting that decided it, or that Reach couldn't judge.
    pub source: Option<String>,
    pub key: Option<String>,
    pub unsure: Option<Unsure>,
    pub confidence: Confidence,
}

/// Why a section has nothing in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {
    pub section: String,
    pub outcome: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Derived {
    pub destinations: Vec<Destination>,
    pub findings: Vec<Finding>,
    pub groups: Vec<Group>,
    pub gaps: Vec<Gap>,
    pub sends: Vec<Sends>,
    pub totals: Totals,
    pub empty: Vec<Empty>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub header: Header,
    pub coverage: Vec<Coverage>,
    pub programs: Vec<Program>,
    pub servers: Vec<Server>,
    pub settings: Vec<Setting>,
    pub credentials: Vec<Credential>,
    pub derived: Derived,
}

impl Snapshot {
    pub fn incomplete(&self) -> impl Iterator<Item = &Coverage> {
        self.coverage.iter().filter(|c| c.status == Status::Unavailable)
    }
    pub fn server(&self, id: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.id == id)
    }
    pub fn setting(&self, id: &str) -> Option<&Setting> {
        self.settings.iter().find(|s| s.id == id)
    }
    pub fn credential(&self, id: &str) -> Option<&Credential> {
        self.credentials.iter().find(|s| s.id == id)
    }
    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.derived.findings.iter().find(|f| f.id == id)
    }
}

/// SHA-256 over a domain and length-prefixed parts, so no two lists of parts
/// can run together. Shown as 32 hex digits.
pub fn digest(domain: &str, parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for part in std::iter::once(&domain).chain(parts) {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().iter().take(16).map(|b| format!("{b:02x}")).collect()
}

pub fn name_of<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
}

pub fn server_id(family: Family, source: &str, scope: Scope, label: &str) -> String {
    digest("reach.server.1", &[&name_of(&family), source, &name_of(&scope), label])
}
/// A tool whose name isn't kept. Its place in the file stands in for it.
pub fn unnamed_server_id(family: Family, source: &str, scope: Scope, ordinal: usize) -> String {
    digest("reach.server.unnamed.1", &[&name_of(&family), source, &name_of(&scope), &ordinal.to_string()])
}
/// Stands in for a name that looks like a secret.
pub const WITHHELD: &str = "[name withheld";
pub fn setting_id(family: Family, source: &str, scope: Scope, profile: Option<&str>, key: &str) -> String {
    let marked = profile.map(|p| format!("profile:{p}")).unwrap_or_default();
    digest("reach.setting.1", &[&name_of(&family), source, &name_of(&scope), &marked, key])
}
pub fn credential_id(scope: Scope, location: &str) -> String {
    digest("reach.credential.1", &[&name_of(&scope), location])
}

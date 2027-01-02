//! Every place Reach looks, and nothing else. `reach scope` prints this list.
use crate::model::{Family, Scope};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// `mcpServers` at the top level.
    McpServers,
    /// `servers` at the top level.
    VsCode,
    VsCodeSettings,
    GeminiSettings,
    ClaudeState,
    ClaudeSettings,
    CodexToml,
    Opencode,
    Zed,
}

pub struct Source {
    pub key: &'static str,
    pub family: Family,
    pub scope: Scope,
    pub shape: Shape,
    pub rel: PathBuf,
}

#[cfg(target_os = "macos")]
pub const APPS: &str = "Library/Application Support";
#[cfg(not(target_os = "macos"))]
pub const APPS: &str = ".config";
#[cfg(target_os = "macos")]
pub const MANAGED_ROOT: &str = "/Library/Application Support/ClaudeCode";
#[cfg(not(target_os = "macos"))]
pub const MANAGED_ROOT: &str = "/etc/claude-code";

pub fn all() -> Vec<Source> {
    use Family::*;
    use Scope::*;
    use Shape::*;
    let s = |key, family, scope, shape, rel: String| Source { key, family, scope, shape, rel: rel.into() };
    let home = |r: &str| r.to_string();
    let apps = |r: &str| format!("{APPS}/{r}");
    vec![
        s("claude_code.state", ClaudeCode, User, ClaudeState, home(".claude.json")),
        s("claude_code.settings", ClaudeCode, User, ClaudeSettings, home(".claude/settings.json")),
        s(MANAGED_SETTINGS, ClaudeCode, Managed, ClaudeSettings, home("managed-settings.json")),
        s(MANAGED_DROPINS, ClaudeCode, Managed, ClaudeSettings, home("managed-settings.d/*.json")),
        s("claude_code.managed_mcp", ClaudeCode, Managed, McpServers, home("managed-mcp.json")),
        s("claude_code.workspace_mcp", ClaudeCode, Workspace, McpServers, home(".mcp.json")),
        s("claude_code.workspace_settings", ClaudeCode, Workspace, ClaudeSettings, home(".claude/settings.json")),
        s("claude_code.workspace_local_settings", ClaudeCode, Workspace, ClaudeSettings, home(".claude/settings.local.json")),
        s("codex.config", Codex, User, CodexToml, home(".codex/config.toml")),
        s("codex.workspace_config", Codex, Workspace, CodexToml, home(".codex/config.toml")),
        s("cursor.mcp", Cursor, User, McpServers, home(".cursor/mcp.json")),
        s("cursor.workspace_mcp", Cursor, Workspace, McpServers, home(".cursor/mcp.json")),
        s("vs_code.mcp", Family::VsCode, User, Shape::VsCode, apps("Code/User/mcp.json")),
        s(VS_CODE_SETTINGS, Family::VsCode, User, VsCodeSettings, apps("Code/User/settings.json")),
        s("vs_code.workspace_mcp", Family::VsCode, Workspace, Shape::VsCode, home(".vscode/mcp.json")),
        s("gemini_cli.settings", GeminiCli, User, GeminiSettings, home(".gemini/settings.json")),
        s("gemini_cli.workspace_settings", GeminiCli, Workspace, GeminiSettings, home(".gemini/settings.json")),
        s("claude_desktop.config", ClaudeDesktop, User, McpServers, apps("Claude/claude_desktop_config.json")),
        s("cline.mcp", Cline, User, McpServers, apps("Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json")),
        s("windsurf.mcp", Windsurf, User, McpServers, home(".codeium/windsurf/mcp_config.json")),
        s("opencode.config", Family::Opencode, User, Shape::Opencode, home(".config/opencode/opencode.json")),
        s("opencode.config_jsonc", Family::Opencode, User, Shape::Opencode, home(".config/opencode/opencode.jsonc")),
        s("opencode.workspace_config", Family::Opencode, Workspace, Shape::Opencode, home("opencode.json")),
        s("opencode.workspace_config_jsonc", Family::Opencode, Workspace, Shape::Opencode, home("opencode.jsonc")),
        s("opencode.workspace_dir_config", Family::Opencode, Workspace, Shape::Opencode, home(".opencode/opencode.json")),
        s("opencode.workspace_dir_config_jsonc", Family::Opencode, Workspace, Shape::Opencode, home(".opencode/opencode.jsonc")),
        s("zed.settings", Family::Zed, User, Shape::Zed, home(".config/zed/settings.json")),
        s("zed.workspace_settings", Family::Zed, Workspace, Shape::Zed, home(".zed/settings.json")),
        s("kiro.mcp", Family::Kiro, User, McpServers, home(".kiro/settings/mcp.json")),
        s("kiro.workspace_mcp", Family::Kiro, Workspace, McpServers, home(".kiro/settings/mcp.json")),
    ]
}

/// When HOME is selected, only workspace-specific paths need another check.
pub fn overlaps_home(source: &Source, manifest: &[Source]) -> bool {
    source.scope == Scope::Workspace && manifest.iter().any(|s| s.scope == Scope::User && s.rel == source.rel)
}

/// Read only for what VS Code sends home. It can't add a finding, and having
/// it doesn't mean an agent is set up.
pub const VS_CODE_SETTINGS: &str = "vs_code.settings";

/// Every file an administrator adds beside the managed settings, read as one.
/// They apply after that file, in name order, so the last one to set a value wins.
pub const MANAGED_DROPINS: &str = "claude_code.managed_settings_folder";
pub const MANAGED_SETTINGS: &str = "claude_code.managed_settings";

/// The entry for one project inside `~/.claude.json`.
pub const CLAUDE_PROJECT: &str = "claude_code.state_project";

/// Settings that move an agent's files somewhere Reach does not look.
pub const MOVED_BY: [(&str, Family, &str); 3] = [("CLAUDE_CONFIG_DIR", Family::ClaudeCode, ".claude"), ("CODEX_HOME", Family::Codex, ".codex"), ("GEMINI_CLI_HOME", Family::GeminiCli, "")];

/// (kind, path under home). Metadata only.
pub const CREDENTIALS: [(&str, &str); 15] = [
    ("aws", ".aws/credentials"),
    ("aws_config", ".aws/config"),
    ("aws_sso", ".aws/sso/cache"),
    ("github_cli", ".config/gh/hosts.yml"),
    ("kubernetes", ".kube/config"),
    ("google_cloud", ".config/gcloud/application_default_credentials.json"),
    ("google_cloud", ".config/gcloud/credentials.db"),
    ("azure", ".azure/msal_token_cache.json"),
    ("docker", ".docker/config.json"),
    ("npm", ".npmrc"),
    ("pypi", ".pypirc"),
    ("netrc", ".netrc"),
    ("git", ".git-credentials"),
    ("claude_code", ".claude/.credentials.json"),
    ("codex", ".codex/auth.json"),
];

pub fn is_ssh_key_name(n: &str) -> bool {
    (n.starts_with("id_") && !n.ends_with(".pub")) || n.ends_with(".pem") || n.ends_with(".key")
}
pub fn is_env_name(n: &str) -> bool {
    (n == ".env" || n.starts_with(".env.")) && ![".example", ".sample", ".template", ".dist"].iter().any(|s| n.ends_with(s))
}

/// Folders that hold agent programs, under home. `*` stands for one version.
pub const PROGRAM_DIRS: [&str; 17] = [
    ".local/bin",
    ".claude/local",
    ".volta/bin",
    ".asdf/shims",
    ".local/share/mise/shims",
    ".npm-global/bin",
    ".npm-packages/bin",
    ".bun/bin",
    ".yarn/bin",
    ".cargo/bin",
    "Library/pnpm",
    ".local/share/pnpm",
    ".nvm/versions/node/*/bin",
    ".fnm/node-versions/*/installation/bin",
    ".local/share/fnm/node-versions/*/installation/bin",
    ".asdf/installs/nodejs/*/bin",
    ".local/share/mise/installs/node/*/bin",
];
pub const SYSTEM_PROGRAM_DIRS: [&str; 3] = ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"];
pub const PROGRAMS: [(Family, &str); 2] = [(Family::ClaudeCode, "claude"), (Family::Codex, "codex")];

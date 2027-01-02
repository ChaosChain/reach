# Everything Reach looks at

This is the output of `reach scope` on a Mac. On Linux, `~/Library/Application Support` is `~/.config`, and the managed settings are in `/etc/claude-code`.

```text
Worldline Reach   Everything Reach looks at

Settings it reads
  Claude Code     ~/.claude.json
  Claude Code     ~/.claude/settings.json
  Codex           ~/.codex/config.toml
  Cursor          ~/.cursor/mcp.json
  VS Code         ~/Library/Application Support/Code/User/mcp.json
  VS Code         ~/Library/Application Support/Code/User/settings.json
  Gemini CLI      ~/.gemini/settings.json
  Claude Desktop  ~/Library/Application Support/Claude/claude_desktop_config.json
  Cline           ~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json
  Windsurf        ~/.codeium/windsurf/mcp_config.json
  OpenCode        ~/.config/opencode/opencode.json
  OpenCode        ~/.config/opencode/opencode.jsonc
  Zed             ~/.config/zed/settings.json
  Kiro            ~/.kiro/settings/mcp.json

Settings an administrator can add
  Claude Code     /Library/Application Support/ClaudeCode/managed-settings.json
  Claude Code     /Library/Application Support/ClaudeCode/managed-settings.d/*.json
  Claude Code     /Library/Application Support/ClaudeCode/managed-mcp.json

Settings it reads only in a folder you name with --workspace
  Claude Code     <workspace>/.mcp.json
  Claude Code     <workspace>/.claude/settings.json
  Claude Code     <workspace>/.claude/settings.local.json
  Codex           <workspace>/.codex/config.toml
  Cursor          <workspace>/.cursor/mcp.json
  VS Code         <workspace>/.vscode/mcp.json
  Gemini CLI      <workspace>/.gemini/settings.json
  OpenCode        <workspace>/opencode.json
  OpenCode        <workspace>/opencode.jsonc
  OpenCode        <workspace>/.opencode/opencode.json
  OpenCode        <workspace>/.opencode/opencode.jsonc
  Zed             <workspace>/.zed/settings.json
  Kiro            <workspace>/.kiro/settings/mcp.json
  Claude Code     ~/.claude.json, the entry for that folder only

Files it checks for but never opens
  ~/.aws/credentials
  ~/.aws/config
  ~/.aws/sso/cache
  ~/.config/gh/hosts.yml
  ~/.kube/config
  ~/.config/gcloud/application_default_credentials.json
  ~/.config/gcloud/credentials.db
  ~/.azure/msal_token_cache.json
  ~/.docker/config.json
  ~/.npmrc
  ~/.pypirc
  ~/.netrc
  ~/.git-credentials
  ~/.claude/.credentials.json
  ~/.codex/auth.json
  ~/.ssh/id_*, *.pem, *.key (not *.pub)

Files it checks for in that folder but never opens
  <workspace>/.env, .env.* (not .example, .sample, .template, .dist)

Folders it looks in for claude and codex. It never runs them
  /opt/homebrew/bin
  /usr/local/bin
  /usr/bin
  ~/.local/bin
  ~/.claude/local
  ~/.volta/bin
  ~/.asdf/shims
  ~/.local/share/mise/shims
  ~/.npm-global/bin
  ~/.npm-packages/bin
  ~/.bun/bin
  ~/.yarn/bin
  ~/.cargo/bin
  ~/Library/pnpm
  ~/.local/share/pnpm
  ~/.nvm/versions/node/*/bin
  ~/.fnm/node-versions/*/installation/bin
  ~/.local/share/fnm/node-versions/*/installation/bin
  ~/.asdf/installs/nodejs/*/bin
  ~/.local/share/mise/installs/node/*/bin

Settings files can contain secrets. Reach reads them in memory. It keeps tool
names, packages, hosts, permission settings and what is sent home, and leaves
out every value it recognises as a secret. It uses no network and starts no
program.
```

`reach check` reads only the settings in one folder, listed above with `<workspace>`. It doesn’t look at your home folder, an administrator’s settings, key files or programs.

VS Code’s `settings.json` is read for one thing: whether VS Code’s usage data and crash reports are turned off. Reach keeps those three settings and nothing else from it.

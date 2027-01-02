//! SARIF 2.1.0 output for `reach check`, suitable for GitHub Code Scanning
//! and other static-analysis viewers.
use crate::check::{verdict, Check, Problem, Unfinished};
use crate::model::{GroupKind, Priority, Rule, VERSION};
use serde_json::{json, Map, Value};

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
const TOOL_NAME: &str = "Worldline Reach";
const INFO_URI: &str = "https://github.com/ChaosChain/reach";
const RULES_URI: &str = "https://github.com/ChaosChain/reach#what-it-checks";
const UNFINISHED_NOTIFICATION_ID: &str = "reach.unfinished";

struct RuleMeta {
    id: &'static str,
    name: &'static str,
    short: &'static str,
    full: &'static str,
    help: &'static str,
    default_level: &'static str,
    security_severity: &'static str,
}

const RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "mcp.secret_with_mutable_package",
        name: "McpSecretWithMutablePackage",
        short: "MCP tool runs an unpinned package with an inline secret",
        full: "The tool starts a package with no exact version and its settings include a literal secret. A new package release would receive that secret the next time the tool starts.",
        help: "Pin the package to an exact version or digest you trust, move the secret into an environment variable or secret store, and rotate the secret if it was ever committed.",
        default_level: "error",
        security_severity: "9.0",
    },
    RuleMeta {
        id: "mcp.secret_over_http",
        name: "McpSecretOverHttp",
        short: "MCP tool sends an inline secret over unencrypted HTTP",
        full: "The tool connects to an http:// address and its settings include a literal secret. Anyone on the network path could read or alter the traffic and steal the secret.",
        help: "Switch the address to https://, move the secret out of the settings file into an environment variable or secret store, and rotate the secret.",
        default_level: "error",
        security_severity: "9.0",
    },
    RuleMeta {
        id: "codex.without_limits",
        name: "CodexWithoutLimits",
        short: "Codex runs outside its sandbox and never asks for approval",
        full: "Both sandbox_mode is danger-full-access and approval_policy is never. Nothing in these settings limits or pauses a command before it runs.",
        help: "Set sandbox_mode to \"workspace-write\" or \"read-only\" and approval_policy to \"on-request\".",
        default_level: "error",
        security_severity: "8.5",
    },
    RuleMeta {
        id: "mcp.inline_secret",
        name: "McpInlineSecret",
        short: "Secret written directly in MCP tool settings",
        full: "A literal secret appears in the tool’s configuration file. Anything that can read the file or repository history can read the secret.",
        help: "Move the secret out of the file into an environment variable or secret store, and rotate it if the file was ever shared or committed.",
        default_level: "error",
        security_severity: "8.0",
    },
    RuleMeta {
        id: "mcp.http",
        name: "McpHttp",
        short: "Remote MCP tool connects without encryption",
        full: "The tool’s address starts with http:// instead of https://. What the agent sends to this tool and receives back can be read or modified in transit.",
        help: "Use an https:// address if the service supports TLS.",
        default_level: "error",
        security_severity: "7.5",
    },
    RuleMeta {
        id: "mcp.unpinned",
        name: "McpUnpinned",
        short: "MCP tool runs a package without an exact version",
        full: "The tool starts an npm, PyPI or Docker package with no pinned version or digest. A newer release can run automatically the next time the tool starts.",
        help: "Pin the package to an exact version you trust (for example package@1.2.3, package==1.2.3, or an @sha256 image digest).",
        default_level: "warning",
        security_severity: "5.5",
    },
    RuleMeta {
        id: "claude.bypass",
        name: "ClaudeBypass",
        short: "Claude Code skips permission prompts",
        full: "permissions.defaultMode is set to bypassPermissions, allowing commands, edits and tools to run without prompting.",
        help: "Set permissions.defaultMode to \"default\" or \"acceptEdits\".",
        default_level: "error",
        security_severity: "8.0",
    },
    RuleMeta {
        id: "claude.shell",
        name: "ClaudeShell",
        short: "Claude Code includes a broad Bash allow rule",
        full: "permissions.allow permits Bash commands without restriction, enabling arbitrary shell execution with your account’s privileges.",
        help: "Replace the broad Bash allow rule with the specific commands the project needs, such as Bash(npm test).",
        default_level: "error",
        security_severity: "8.0",
    },
    RuleMeta {
        id: "claude.auto_mcp",
        name: "ClaudeAutoMcp",
        short: "Claude Code auto-approves project MCP servers",
        full: "enableAllProjectMcpServers is enabled, allowing a repository’s own MCP tools to start automatically without asking.",
        help: "Remove enableAllProjectMcpServers and approve each project’s tools when prompted.",
        default_level: "warning",
        security_severity: "5.5",
    },
    RuleMeta {
        id: "claude.hooks_disabled",
        name: "ClaudeHooksDisabled",
        short: "Claude Code hooks are disabled",
        full: "disableAllHooks is enabled, preventing configured hooks — including security checks — from running.",
        help: "Remove disableAllHooks if you rely on any hook.",
        default_level: "warning",
        security_severity: "5.0",
    },
    RuleMeta {
        id: "codex.full_access",
        name: "CodexFullAccess",
        short: "Codex runs commands outside its sandbox",
        full: "sandbox_mode is set to danger-full-access, allowing commands to modify any file your account can change and use the network.",
        help: "Set sandbox_mode to \"workspace-write\" or \"read-only\".",
        default_level: "error",
        security_severity: "8.0",
    },
    RuleMeta {
        id: "codex.no_approval",
        name: "CodexNoApproval",
        short: "Codex never asks for approval before acting",
        full: "approval_policy is set to never, so Codex executes actions without pausing for confirmation.",
        help: "Set approval_policy to \"on-request\" if you want to be asked before actions run.",
        default_level: "warning",
        security_severity: "5.0",
    },
    RuleMeta {
        id: "credential.broad_mode",
        name: "CredentialBroadMode",
        short: "Credential file is readable by group or other accounts",
        full: "File permissions allow group or other local accounts to read a file that usually holds credentials.",
        help: "Restrict the file permissions so only your account can read it (mode 600).",
        default_level: "error",
        security_severity: "7.5",
    },
];

fn rule_id(p: &Problem) -> &'static str {
    if let Some(kind) = p.group {
        return match kind {
            GroupKind::SecretWithMutablePackage => "mcp.secret_with_mutable_package",
            GroupKind::SecretOverHttp => "mcp.secret_over_http",
            GroupKind::CodexWithoutLimits => "codex.without_limits",
        };
    }
    match p.findings.first().map(|f| f.rule) {
        Some(Rule::McpInlineSecret) => "mcp.inline_secret",
        Some(Rule::McpHttp) => "mcp.http",
        Some(Rule::McpUnpinned) => "mcp.unpinned",
        Some(Rule::ClaudeBypass) => "claude.bypass",
        Some(Rule::ClaudeShell) => "claude.shell",
        Some(Rule::ClaudeAutoMcp) => "claude.auto_mcp",
        Some(Rule::ClaudeHooksDisabled) => "claude.hooks_disabled",
        Some(Rule::CodexFullAccess) => "codex.full_access",
        Some(Rule::CodexNoApproval) => "codex.no_approval",
        Some(Rule::CredentialBroadMode) => "credential.broad_mode",
        None => "mcp.unpinned",
    }
}

fn rule_index(id: &str) -> usize {
    RULES.iter().position(|r| r.id == id).unwrap_or(0)
}

fn result_level(p: &Problem) -> &'static str {
    if p.findings.iter().any(|f| f.priority == Priority::High) { "error" } else { "warning" }
}

/// Encodes a repository-relative path as a valid RFC 3986 URI reference.
fn encode_uri_path(path: &str) -> String {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        let mut encoded = String::with_capacity(seg.len());
        for &b in seg.as_bytes() {
            let safe = b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'@' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=');
            if safe {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        parts.push(encoded);
    }
    if parts.is_empty() { ".".into() } else { parts.join("/") }
}

fn physical_location(file: &str, line: Option<usize>) -> Value {
    let mut phys = Map::new();
    phys.insert(
        "artifactLocation".into(),
        json!({
            "uri": encode_uri_path(file),
            "uriBaseId": "%SRCROOT%",
        }),
    );
    if let Some(n) = line.filter(|&n| n >= 1) {
        phys.insert("region".into(), json!({ "startLine": n }));
    }
    json!({ "physicalLocation": Value::Object(phys) })
}

fn problem_message(p: &Problem) -> String {
    let (title, matters) = p.sentences();
    let mut text = format!("{title} {matters} Fix: {}", p.change);
    for (label, value) in p.names() {
        text.push_str(&format!("\n{label}: {value}"));
    }
    text
}

fn unfinished_message(u: &Unfinished) -> String {
    let mut text = format!("Not checked: {}", u.sentence());
    if let Some(name) = &u.name {
        text.push_str(&format!("\nName in the file: {name}"));
    }
    text
}

fn rule_descriptor(r: &RuleMeta) -> Value {
    json!({
        "id": r.id,
        "name": r.name,
        "shortDescription": { "text": r.short },
        "fullDescription": { "text": r.full },
        "help": {
            "text": r.help,
            "markdown": format!("{}\n\n{}", r.full, r.help),
        },
        "helpUri": RULES_URI,
        "defaultConfiguration": { "level": r.default_level },
        "properties": {
            "tags": ["security", "agent-settings"],
            "precision": "high",
            "problem.severity": r.default_level,
            "security-severity": r.security_severity,
        },
    })
}

/// Builds a deterministic SARIF 2.1.0 document for a `reach check` result.
pub fn sarif(c: &Check) -> Value {
    let rules: Vec<Value> = RULES.iter().map(rule_descriptor).collect();
    let results: Vec<Value> = c
        .problems
        .iter()
        .map(|p| {
            let id = rule_id(p);
            let mut props = Map::new();
            props.insert("id".into(), json!(p.id));
            props.insert("agent".into(), json!(p.agent));
            props.insert("findings".into(), json!(p.findings.iter().map(|f| f.rule.id()).collect::<Vec<_>>()));
            if let Some(name) = &p.name {
                props.insert("nameInFile".into(), json!(name));
            }
            json!({
                "ruleId": id,
                "ruleIndex": rule_index(id),
                "level": result_level(p),
                "message": { "text": problem_message(p) },
                "locations": [physical_location(&p.file, p.line)],
                "partialFingerprints": {
                    "worldlineReachId/v1": p.id,
                },
                "properties": Value::Object(props),
            })
        })
        .collect();

    let new_unfinished = c.unfinished.iter().filter(|u| !u.already_there).count();
    let notifications: Vec<Value> = c
        .unfinished
        .iter()
        .map(|u| {
            let mut props = Map::new();
            props.insert("alreadyThere".into(), json!(u.already_there));
            if let Some(name) = &u.name {
                props.insert("nameInFile".into(), json!(name));
            }
            json!({
                "descriptor": { "id": UNFINISHED_NOTIFICATION_ID },
                "level": if u.already_there { "note" } else { "warning" },
                "message": { "text": unfinished_message(u) },
                "locations": [physical_location(&u.file, None)],
                "properties": Value::Object(props),
            })
        })
        .collect();

    let mut invocation = Map::new();
    invocation.insert("executionSuccessful".into(), json!(new_unfinished == 0));
    if !notifications.is_empty() {
        invocation.insert("toolExecutionNotifications".into(), Value::Array(notifications));
    }
    invocation.insert(
        "properties".into(),
        json!({
            "compared": c.compared,
            "settingsFiles": c.settings_files,
            "alreadyThere": c.already_there,
            "unfinishedCount": c.unfinished.len(),
            "newUnfinishedCount": new_unfinished,
            "verdict": verdict(c),
        }),
    );

    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "semanticVersion": VERSION,
                        "informationUri": INFO_URI,
                        "rules": rules,
                        "notifications": [
                            {
                                "id": UNFINISHED_NOTIFICATION_ID,
                                "name": "UnfinishedCheck",
                                "shortDescription": { "text": "Reach could not check a settings file or entry" },
                                "fullDescription": { "text": "Reach encountered a settings file or entry it could not read or evaluate (for example invalid syntax, a symlink, or an unresolved variable)." },
                                "defaultConfiguration": { "level": "warning" },
                            }
                        ],
                    }
                },
                "results": results,
                "invocations": [Value::Object(invocation)],
            }
        ]
    })
}

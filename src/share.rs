//! The only thing Reach offers for sharing: counts. Built from a type that
//! has no room for a name, a path or an identifier.
use crate::compare::Comparison;
use crate::model::{Snapshot, Status};
use crate::sources::VS_CODE_SETTINGS;
use crate::words::{capital, count, number};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Snapshot,
    Comparison,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub schema: String,
    pub mode: Mode,
    pub agent_configs: u32,
    pub mcp_entries: u32,
    pub findings: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_findings: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_with_subject: Option<u32>,
}

/// `None` when any check is missing or the counts don't add up.
pub fn project(now: &Snapshot, change: Option<&Comparison>) -> Option<Share> {
    let n = |v: usize| u32::try_from(v).ok().filter(|v| *v <= 100_000);
    let t = now.derived.totals;
    // What VS Code sends home isn't on the card and can't change its counts.
    let aside = now.coverage.iter().filter(|c| c.source == VS_CODE_SETTINGS && c.status == Status::Unavailable).count();
    if t.incomplete_checks > aside || change.is_some_and(|c| c.not_compared.iter().any(|n| !n.counts_hold)) {
        return None;
    }
    let mut s = Share {
        schema: "worldline.reach.share.v1".into(),
        mode: if change.is_some() { Mode::Comparison } else { Mode::Snapshot },
        agent_configs: n(t.agent_configs)?,
        mcp_entries: n(t.mcp_entries)?,
        findings: n(t.findings)?,
        previous_findings: None,
        cleared: None,
        added: None,
        removed_with_subject: None,
    };
    if let Some(c) = change {
        if c.findings + c.cleared.len() + c.removed_with_subject.len() != c.previous_findings + c.new.len() || c.findings != t.findings {
            return None;
        }
        s.previous_findings = Some(n(c.previous_findings)?);
        s.cleared = Some(n(c.cleared.len())?);
        s.added = Some(n(c.new.len())?);
        s.removed_with_subject = Some(n(c.removed_with_subject.len())?);
    }
    Some(s)
}

/// The headline, then the lines under it. The preview and the image both use this.
pub fn lines(s: &Share) -> (String, Vec<String>) {
    let say = |n: u32, one: &str, many: &str| format!("{} {}", number(n as usize), if n == 1 { one } else { many });
    let now = s.findings;
    let scope = format!("{} · {}", count(s.agent_configs as usize, "agent configuration", "agent configurations"), count(s.mcp_entries as usize, "MCP entry", "MCP entries"));
    let (Some(was), Some(cleared), Some(added), Some(removed)) = (s.previous_findings, s.cleared, s.added, s.removed_with_subject) else {
        let head = if now == 0 { "No findings in the settings Reach checked.".into() } else { format!("{} to look at.", capital(&say(now, "finding", "findings"))) };
        return (head, vec![scope]);
    };
    let remain = match now {
        0 => "None remain.".to_string(),
        1 => "One remains.".into(),
        n => format!("{} remain.", capital(&number(n as usize))),
    };
    let head = match (cleared, added, removed) {
        (0, 0, 0) => format!("No change. {remain}"),
        (0, 0, r) => format!("{} went with something removed or turned off. {remain}", capital(&say(r, "finding", "findings"))),
        (0, a, _) => format!("{}. {remain}", capital(&say(a, "new finding", "new findings"))),
        (c, a, _) if a > 0 => format!("{} new, {} cleared. {remain}", capital(&number(a as usize)), number(c as usize)),
        (c, _, _) => format!("{} cleared. {remain}", capital(&say(c, "finding", "findings"))),
    };
    (
        head,
        vec![
            format!("{} before · {now} now", count(was as usize, "finding", "findings")),
            scope,
            format!("{} new · {removed} gone with something removed or turned off", added),
        ],
    )
}

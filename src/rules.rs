//! Findings, groups and totals. Pure functions of the rows, so a saved scan
//! can be recomputed and compared with what it claims.
use crate::model::*;
use crate::sends;
use crate::servers::{is_loopback, usual_host};
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn finding(rule: Rule, subject: &str, source: &str, priority: Priority) -> Finding {
    Finding { id: format!("R-{}", digest("reach.finding.1", &[&rule.id(), subject])), rule, subject: subject.into(), source: source.into(), priority, confidence: Confidence::Derived }
}

fn private_network(h: &str) -> bool {
    match h.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(i)) => i.is_private() || i.is_link_local(),
        Ok(std::net::IpAddr::V6(i)) => i.to_ipv4_mapped().is_some_and(|m| m.is_private()) || (i.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => !h.contains('.') || [".local", ".internal", ".lan", ".home.arpa"].iter().any(|s| h.ends_with(s)),
    }
}

/// An administrator can block the mode that skips prompts.
pub fn bypass_blocked(settings: &[Setting]) -> bool {
    settings.iter().any(|s| s.scope == Scope::Managed && s.key == "disable_bypass" && s.value == "disable")
}

/// A restriction in any scanned settings layer can narrow a broad Bash allow.
pub fn bash_restrictions(settings: &[Setting]) -> Option<&'static str> {
    let has = |key: &str| settings.iter().any(|s| s.key == key);
    match (has("bash_deny"), has("bash_ask")) {
        (true, true) => Some("deny and ask rules"),
        (true, false) => Some("a deny rule"),
        (false, true) => Some("an ask rule"),
        _ => None,
    }
}

pub fn derive(coverage: &[Coverage], programs: &[Program], servers: &[Server], settings: &[Setting], credentials: &[Credential]) -> Derived {
    use Priority::*;
    let mut findings = Vec::new();
    for s in servers {
        let mut add = |rule, p| findings.push(finding(rule, &s.id, &s.source, p));
        if s.secret == Secret::Literal {
            add(Rule::McpInlineSecret, High);
        }
        if !s.enabled {
            continue;
        }
        if s.pin == Pin::Mutable {
            add(Rule::McpUnpinned, Review);
        }
        if s.scheme == Some(Scheme::Http) {
            match s.host.as_deref() {
                Some(h) if is_loopback(h) => {}
                Some(h) if private_network(h) => add(Rule::McpHttp, Review),
                Some(_) => add(Rule::McpHttp, High),
                None => {}
            }
        }
    }
    let blocked = bypass_blocked(settings);
    for s in settings {
        let hit = match (s.key.as_str(), s.value.as_str()) {
            ("permission_mode", "bypassPermissions") => Some((Rule::ClaudeBypass, if blocked { Review } else { High })),
            ("bash_allow", "every_command") => Some((Rule::ClaudeShell, High)),
            ("project_servers", "approved_automatically") => Some((Rule::ClaudeAutoMcp, Review)),
            ("hooks", "all_disabled") => Some((Rule::ClaudeHooksDisabled, Review)),
            ("sandbox_mode", "danger-full-access") => Some((Rule::CodexFullAccess, High)),
            ("approval_policy", "never") => Some((Rule::CodexNoApproval, Review)),
            _ => None,
        };
        if let Some((rule, p)) = hit {
            findings.push(finding(rule, &s.id, &s.source, p));
        }
    }
    for c in credentials.iter().filter(|c| c.others_have_read_bits == Some(true)) {
        findings.push(finding(Rule::CredentialBroadMode, &c.id, &c.source, High));
    }
    findings.sort_by(|a, b| (a.priority, a.rule.id(), &a.subject).cmp(&(b.priority, b.rule.id(), &b.subject)));

    let mut gaps = Vec::new();
    for s in servers {
        let mut gap = |kind| gaps.push(Gap { subject: s.id.clone(), source: s.source.clone(), kind });
        if s.secret == Secret::Unclear {
            gap(GapKind::Secret);
        }
        if s.enabled && s.pin == Pin::Unknown {
            gap(GapKind::Version);
        }
        if s.enabled && (s.scheme == Some(Scheme::Unknown) || (s.scheme == Some(Scheme::Http) && s.host.is_none())) {
            gap(GapKind::Address);
        }
    }
    gaps.extend(settings.iter().filter(|s| s.value == "unrecognised").map(|s| Gap { subject: s.id.clone(), source: s.source.clone(), kind: GapKind::Setting }));

    let index: HashMap<(Rule, &str), &Finding> = findings.iter().map(|f| ((f.rule, f.subject.as_str()), f)).collect();
    let find = |rule: Rule, subject: &str| index.get(&(rule, subject)).copied();
    let mut groups = Vec::new();
    let mut used = BTreeSet::new();
    let mut group = |kind: GroupKind, a: &Finding, b: &Finding| {
        if used.contains(&a.id) || used.contains(&b.id) {
            return;
        }
        used.insert(a.id.clone());
        used.insert(b.id.clone());
        groups.push(Group { id: format!("G-{}", digest("reach.group.1", &[&name_of(&kind), &a.id, &b.id])), kind, findings: vec![a.id.clone(), b.id.clone()] });
    };
    for (kind, rule) in [(GroupKind::SecretWithMutablePackage, Rule::McpUnpinned), (GroupKind::SecretOverHttp, Rule::McpHttp)] {
        for s in servers {
            if let (Some(a), Some(b)) = (find(rule, &s.id), find(Rule::McpInlineSecret, &s.id)) {
                group(kind, a, b);
            }
        }
    }
    // Both settings must sit in the same file and the same profile.
    let asks: HashMap<_, _> = settings.iter().filter(|s| s.key == "approval_policy").map(|s| ((&s.source, &s.profile), s)).collect();
    for full in settings.iter().filter(|s| s.key == "sandbox_mode") {
        let ask = asks.get(&(&full.source, &full.profile));
        if let Some((a, b)) = ask.and_then(|ask| Some((find(Rule::CodexFullAccess, &full.id)?, find(Rule::CodexNoApproval, &ask.id)?))) {
            group(GroupKind::CodexWithoutLimits, a, b);
        }
    }

    let mut hosts: BTreeMap<(String, HostKind), Vec<String>> = BTreeMap::new();
    for s in servers {
        if let Some(h) = s.host.as_ref().filter(|h| !is_loopback(h)) {
            hosts.entry((h.clone(), HostKind::Configured)).or_default().push(s.id.clone());
        }
        if let Some(h) = s.package.as_deref().and_then(usual_host) {
            hosts.entry((h.into(), HostKind::Possible)).or_default().push(s.id.clone());
        }
    }
    let destinations: Vec<Destination> = hosts
        .into_iter()
        .map(|((host, kind), servers)| Destination { host, kind, confidence: if kind == HostKind::Configured { Confidence::Measured } else { Confidence::Heuristic }, servers })
        .collect();

    let families: BTreeSet<Family> = coverage.iter().filter(|c| c.status == Status::Checked && c.source != crate::sources::VS_CODE_SETTINGS).filter_map(|c| c.family).collect();
    let totals = Totals {
        agent_configs: families.len(),
        mcp_entries: servers.len(),
        findings: findings.len(),
        incomplete_checks: coverage.iter().filter(|c| c.status == Status::Unavailable).count() + gaps.len(),
    };
    let sends = sends::derive(coverage, programs, settings);
    let outcome = |n: usize, none: &str| (n == 0).then(|| if totals.incomplete_checks > 0 { "some_checks_incomplete".to_string() } else { none.to_string() });
    let empty = [
        ("servers", outcome(servers.len(), "none_configured_in_checked_locations")),
        ("settings", outcome(settings.len(), "no_recognised_setting_in_checked_locations")),
        ("credentials", outcome(credentials.len(), "none_found_in_checked_locations")),
        ("destinations", outcome(destinations.len(), "none_named_in_checked_locations")),
        ("findings", outcome(findings.len(), "no_rule_matched")),
        ("sends", outcome(sends.len(), "no_covered_agent_found")),
    ]
    .into_iter()
    .filter_map(|(s, o)| Some(Empty { section: s.into(), outcome: o? }))
    .collect();
    Derived { destinations, findings, groups, gaps, sends, totals, empty }
}

/// What to show first: a group, or one finding on its own.
pub enum Item<'a> {
    Pair(&'a Group),
    One(&'a Finding),
}
impl Item<'_> {
    pub fn id(&self) -> &str {
        match self {
            Item::Pair(g) => &g.id,
            Item::One(f) => &f.id,
        }
    }
}
pub fn reading_order(d: &Derived) -> Vec<Item<'_>> {
    let mut groups: Vec<&Group> = d.groups.iter().collect();
    groups.sort_by_key(|g| g.kind);
    let grouped: BTreeSet<&String> = d.groups.iter().flat_map(|g| &g.findings).collect();
    groups.into_iter().map(Item::Pair).chain(d.findings.iter().filter(|f| !grouped.contains(&f.id)).map(Item::One)).collect()
}

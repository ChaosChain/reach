//! Two scans of the same account and folder. Only sources that were read in
//! full both times are compared; the rest is reported as not compared.
use crate::model::*;
use crate::rules;
use crate::words;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mismatch {
    NotAReachScan,
    InconsistentScan,
    PlatformMismatch,
    ScopeMismatch,
    RulesetMismatch,
}
impl Mismatch {
    pub fn words(self) -> &'static str {
        match self {
            Mismatch::NotAReachScan => "That file isn’t a scan this version of Reach can read.",
            Mismatch::InconsistentScan => "That scan’s totals don’t match its contents, so it may have been edited. Save a new one.",
            Mismatch::PlatformMismatch => "The two scans come from different kinds of computer.",
            Mismatch::ScopeMismatch => "The two scans cover different accounts or folders. Save both with the same --workspace choice.",
            Mismatch::RulesetMismatch => "That scan was saved by a different version of Reach, with different rules. Save a new one with this version.",
        }
    }
}

/// A saved scan is unsigned, but it must account for the full manifest.
/// Reconstruct the expected scope independently of the submitted totals.
fn valid_coverage(s: &Snapshot) -> bool {
    use crate::sources::*;
    use Status::*;
    if s.header.workspace_is_home && !s.header.workspace_selected {
        return false;
    }
    if s.programs.len() != PROGRAMS.len() || !PROGRAMS.iter().all(|(f, _)| {
        s.programs.iter().any(|p| p.family == *f && p.confidence == Confidence::Measured && p.found != Found::NotChecked)
    }) {
        return false;
    }
    let manifest = all();
    let mut expected = HashMap::new();
    for src in &manifest {
        let shared = s.header.workspace_is_home && overlaps_home(src, &manifest);
        expected.insert(src.key.to_owned(), (Some(src.family), src.scope, shared));
    }
    expected.insert(CLAUDE_PROJECT.into(), (Some(Family::ClaudeCode), Scope::Workspace, false));
    for (_, rel) in CREDENTIALS {
        expected.insert(format!("credentials.{rel}"), (None, Scope::User, false));
    }
    expected.insert("credentials.ssh".into(), (None, Scope::User, false));
    expected.insert("credentials.workspace_env".into(), (None, Scope::Workspace, false));
    for c in &s.coverage {
        if c.confidence != Confidence::Measured || c.location.is_empty() {
            return false;
        }
        let Some((family, scope, shared)) = expected.remove(&c.source) else {
            // Only an explicit environment override adds a supplementary gap.
            if MOVED_BY.iter().any(|(_, f, _)| c.source == format!("{}.location", name_of(f)))
                && c.family.is_none() && c.scope == Scope::User && c.status == Unavailable && c.reason == Some(Reason::LocationOverride) {
                continue;
            }
            return false;
        };
        if (c.family, c.scope) != (family, scope) {
            return false;
        }
        let valid = if scope == Scope::Workspace && !s.header.workspace_selected {
            c.status == OutOfScope && c.reason == Some(Reason::WorkspaceNotSelected)
        } else if shared {
            c.status == OutOfScope && c.reason == Some(Reason::SameFileAsHome)
        } else {
            match (c.status, c.reason) {
                (Checked | Absent, None) => true,
                (Unavailable, Some(Reason::WorkspaceNotSelected | Reason::SameFileAsHome | Reason::LocationOverride)) => false,
                (Unavailable, Some(_)) => true,
                _ => false,
            }
        };
        if !valid {
            return false;
        }
        // A fixed candidate is checked exactly when its metadata was captured.
        // The two directory listings may instead be empty or partially read.
        if family.is_none() && !matches!(c.source.as_str(), "credentials.ssh" | "credentials.workspace_env") {
            let mut rows = s.credentials.iter().filter(|x| x.source == c.source);
            if (c.status == Checked) != rows.next().is_some() || rows.next().is_some() {
                return false;
            }
        }
    }
    let checked = |source: &str, family: Option<Family>, scope: Scope| {
        s.coverage.iter().any(|c| c.source == source && c.family == family && c.scope == scope &&
            (c.status == Checked || (c.status == Unavailable && matches!(source, "credentials.ssh" | "credentials.workspace_env"))))
    };
    expected.is_empty()
        && s.servers.iter().all(|x| x.confidence == Confidence::Derived && checked(&x.source, Some(x.family), x.scope))
        && s.settings.iter().all(|x| x.confidence == Confidence::Measured && checked(&x.source, Some(x.family), x.scope))
        && s.credentials.iter().all(|x| x.confidence == Confidence::Measured && checked(&x.source, None, x.scope))
}

/// Parses a saved scan and recomputes everything it claims.
pub fn load(text: &str) -> Result<Snapshot, Mismatch> {
    let s: Snapshot = serde_json::from_str(text).map_err(|_| {
        let old = serde_json::from_str::<serde_json::Value>(text).is_ok_and(|v| v["header"]["schema"] == "worldline.reach.scan.v1");
        if old { Mismatch::RulesetMismatch } else { Mismatch::NotAReachScan }
    })?;
    if s.header.schema != SCAN_SCHEMA || s.header.identity_version != IDENTITY {
        return Err(Mismatch::NotAReachScan);
    }
    if s.header.ruleset_version != RULESET {
        return Err(Mismatch::RulesetMismatch);
    }
    let unique = |ids: Vec<&String>| ids.iter().collect::<BTreeSet<_>>().len() == ids.len();
    let ids_hold = s.servers.iter().all(|x| x.label.as_ref().is_none_or(|l| x.id == server_id(x.family, &x.source, x.scope, l)))
        && s.servers.len() + s.settings.len() + s.credentials.len() <= 50_000
        && s.settings.iter().all(|x| x.id == setting_id(x.family, &x.source, x.scope, x.profile.as_deref(), &x.key))
        && s.credentials.iter().all(|x| x.id == credential_id(x.scope, &x.location))
        && unique(s.servers.iter().map(|x| &x.id).collect())
        && unique(s.settings.iter().map(|x| &x.id).collect())
        && unique(s.credentials.iter().map(|x| &x.id).collect())
        && unique(s.coverage.iter().map(|x| &x.source).collect());
    if !ids_hold || !valid_coverage(&s) || rules::derive(&s.coverage, &s.programs, &s.servers, &s.settings, &s.credentials) != s.derived {
        return Err(Mismatch::InconsistentScan);
    }
    Ok(s)
}

#[derive(Debug, Serialize)]
pub struct Change {
    pub name: String,
    pub place: String,
    pub what: &'static str,
    pub before: String,
    pub after: String,
}
#[derive(Debug, Serialize)]
pub struct EntryChange {
    pub name: String,
    pub place: String,
}
#[derive(Debug, Serialize)]
pub struct NotCompared {
    pub location: String,
    pub reason: String,
    /// Findings seen in only one scan, where the other can't say.
    pub findings: Vec<Finding>,
    /// This check can't add or hide a finding, so the counts still hold.
    #[serde(skip)]
    pub counts_hold: bool,
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    pub schema: &'static str,
    pub previous_findings: usize,
    pub findings: usize,
    pub new: Vec<Finding>,
    pub cleared: Vec<Finding>,
    pub removed_with_subject: Vec<Finding>,
    pub remaining: Vec<Finding>,
    pub changed: Vec<Change>,
    pub added_entries: Vec<EntryChange>,
    pub removed_entries: Vec<EntryChange>,
    pub not_compared: Vec<NotCompared>,
}

impl Comparison {
    pub fn complete(&self) -> bool {
        self.not_compared.is_empty()
    }
    /// Findings nobody can call new, cleared or remaining.
    pub fn undecided(&self) -> usize {
        self.not_compared.iter().flat_map(|n| &n.findings).map(|f| &f.id).collect::<BTreeSet<_>>().len()
    }
}

fn complete(s: &Snapshot, source: &str) -> bool {
    s.coverage.iter().any(|c| c.source == source && matches!(c.status, Status::Checked | Status::Absent))
}

pub fn compare(before: &Snapshot, after: &Snapshot) -> Result<Comparison, Mismatch> {
    let (b, a) = (&before.header, &after.header);
    if b.platform != a.platform {
        return Err(Mismatch::PlatformMismatch);
    }
    if b.scope_key != a.scope_key || b.workspace_selected != a.workspace_selected || b.workspace_is_home != a.workspace_is_home {
        return Err(Mismatch::ScopeMismatch);
    }
    if b.ruleset_version != a.ruleset_version {
        return Err(Mismatch::RulesetMismatch);
    }
    let known = |source: &str| complete(before, source) && complete(after, source);
    // A server whose name was withheld can't be told apart from another one.
    let nameless = |s: &Snapshot, id: &str| {
        s.server(id).is_some_and(|x| x.label.is_none())
            || s.setting(id).is_some_and(|x| x.profile.as_deref().is_some_and(|p| p.contains(WITHHELD)))
            || s.credential(id).is_some_and(|x| x.location.contains(WITHHELD))
    };
    // Neither scan may have been unsure about this rule for this subject.
    let gaps: HashMap<&str, Vec<GapKind>> = before.derived.gaps.iter().chain(&after.derived.gaps).fold(HashMap::new(), |mut m, g| {
        m.entry(g.subject.as_str()).or_insert_with(Vec::new).push(g.kind);
        m
    });
    let mode_known = |s: &Snapshot, id: &str| s.credential(id).is_none_or(|c| c.others_have_read_bits.is_some());
    let sure = |f: &Finding| !gaps.get(f.subject.as_str()).is_some_and(|k| k.iter().any(|k| k.hides(f.rule))) && mode_known(before, &f.subject) && mode_known(after, &f.subject);
    let comparable = |s: &Snapshot, f: &Finding| known(&f.source) && !nameless(s, &f.subject) && sure(f);

    let mut out = Comparison {
        schema: "worldline.reach.comparison.v1",
        previous_findings: before.derived.findings.len(),
        findings: after.derived.findings.len(),
        new: vec![],
        cleared: vec![],
        removed_with_subject: vec![],
        remaining: vec![],
        changed: vec![],
        added_entries: vec![],
        removed_entries: vec![],
        not_compared: vec![],
    };
    for f in &after.derived.findings {
        if before.finding(&f.id).is_some() {
            out.remaining.push(f.clone());
        } else if comparable(after, f) {
            out.new.push(f.clone());
        }
    }
    for f in before.derived.findings.iter().filter(|f| after.finding(&f.id).is_none() && comparable(before, f)) {
        let still_there = if let Some(was) = before.server(&f.subject) {
            // A tool that was turned off wasn't fixed.
            after.server(&f.subject).is_some_and(|now| now.enabled || !was.enabled || f.rule == Rule::McpInlineSecret)
        } else if before.credential(&f.subject).is_some() {
            after.credential(&f.subject).is_some()
        } else {
            // A setting's slot outlives its value, unless its file or profile went.
            let was = before.setting(&f.subject);
            let file = after.coverage.iter().any(|c| c.source == f.source && c.status == Status::Checked);
            file && was.is_some_and(|w| w.profile.is_none() || after.settings.iter().any(|s| s.source == w.source && s.profile == w.profile))
        };
        if still_there { out.cleared.push(f.clone()) } else { out.removed_with_subject.push(f.clone()) }
    }

    let place = |s: &Snapshot, source: &str| s.coverage.iter().find(|c| c.source == source).map(|c| c.location.clone()).unwrap_or_default();
    let usable = |s: &&Server| known(&s.source) && s.label.is_some();
    for s in after.servers.iter().filter(usable) {
        let entry = || EntryChange { name: s.label.clone().unwrap_or_default(), place: place(after, &s.source) };
        let Some(w) = before.server(&s.id) else {
            out.added_entries.push(entry());
            continue;
        };
        let mut diff = |what, x: String, y: String| {
            if x != y {
                out.changed.push(Change { name: entry().name, place: entry().place, what, before: x, after: y });
            }
        };
        let version = |s: &Server| match s.pin {
            Pin::Fixed => "exact",
            Pin::Mutable => "not fixed",
            Pin::NotApplicable => "doesn’t apply",
            Pin::Unknown => "unknown",
        };
        let secret = |s: &Server| match s.secret {
            Secret::None => "none seen",
            Secret::Reference => "a reference",
            Secret::Literal => "written in the file",
            Secret::Unclear => "couldn’t tell",
        };
        let on = |s: &Server| if s.enabled { "on" } else { "off" };
        diff("starts", words::starts(w), words::starts(s));
        diff("version", version(w).into(), version(s).into());
        diff("secret", secret(w).into(), secret(s).into());
        diff("encryption", w.scheme.map(|x| name_of(&x)).unwrap_or_else(|| "none".into()), s.scheme.map(|x| name_of(&x)).unwrap_or_else(|| "none".into()));
        diff("tool", on(w).into(), on(s).into());
    }
    for s in before.servers.iter().filter(usable).filter(|s| after.server(&s.id).is_none()) {
        out.removed_entries.push(EntryChange { name: s.label.clone().unwrap_or_default(), place: place(before, &s.source) });
    }
    let slots: BTreeSet<&str> = before.settings.iter().chain(&after.settings).filter(|s| known(&s.source)).map(|s| s.id.as_str()).collect();
    for id in slots {
        let (w, n) = (before.setting(id), after.setting(id));
        let value = |s: Option<&Setting>| s.map_or("not set".to_string(), |s| s.value.clone());
        if let (true, Some(s)) = (value(w) != value(n), w.or(n)) {
            out.changed.push(Change { name: s.profile.clone().map_or_else(|| words::family(s.family).to_string(), |p| format!("{} profile {p}", words::family(s.family))), place: place(before, &s.source), what: "setting", before: format!("{} {}", s.key, value(w)), after: format!("{} {}", s.key, value(n)) });
        }
    }

    let mut skipped: Vec<(&Coverage, Reason)> = Vec::new();
    for c in before.incomplete().chain(after.incomplete()) {
        if !skipped.iter().any(|(x, _)| x.source == c.source) {
            skipped.push((c, c.reason.unwrap_or(Reason::ConfigUnreadable)));
        }
    }
    let lost = |source: &str| -> Vec<Finding> {
        let only = |a: &Snapshot, b: &Snapshot| a.derived.findings.iter().filter(|f| f.source == source && b.finding(&f.id).is_none()).cloned().collect::<Vec<_>>();
        [only(before, after), only(after, before)].concat()
    };
    for (c, r) in skipped {
        out.not_compared.push(NotCompared { location: c.location.clone(), reason: words::reason(r).into(), findings: if known(&c.source) { vec![] } else { lost(&c.source) }, counts_hold: c.source == crate::sources::VS_CODE_SETTINGS });
    }
    let mut told = BTreeSet::new();
    for (s, g) in before.derived.gaps.iter().map(|g| (before, g)).chain(after.derived.gaps.iter().map(|g| (after, g))) {
        if known(&g.source) && told.insert((g.subject.as_str(), g.kind)) {
            let w = words::gap(s, g);
            let findings = lost(&g.source).into_iter().filter(|f| f.subject == g.subject && g.kind.hides(f.rule)).collect();
            out.not_compared.push(NotCompared { location: w.0, reason: w.1, findings, counts_hold: false });
        }
    }
    for f in before.derived.findings.iter().chain(&after.derived.findings).filter(|f| known(&f.source)) {
        if !(mode_known(before, &f.subject) && mode_known(after, &f.subject)) {
            let location = before.credential(&f.subject).or(after.credential(&f.subject)).map(|c| c.location.clone()).unwrap_or_default();
            out.not_compared.push(NotCompared { location, reason: "Reach couldn’t tell who may read it".into(), findings: vec![f.clone()], counts_hold: false });
        }
    }
    let unnamed: BTreeSet<&str> = before.servers.iter().chain(&after.servers).filter(|s| s.label.is_none() && known(&s.source)).map(|s| s.source.as_str())
        .chain(before.settings.iter().chain(&after.settings).filter(|s| s.profile.as_deref().is_some_and(|p| p.contains(WITHHELD)) && known(&s.source)).map(|s| s.source.as_str()))
        .chain(before.credentials.iter().chain(&after.credentials).filter(|c| c.location.contains(WITHHELD) && known(&c.source)).map(|c| c.source.as_str()))
        .collect();
    for source in unnamed {
        out.not_compared.push(NotCompared {
            location: place(before, source),
            reason: "a name was withheld because it looks like a secret".into(),
            findings: lost(source).into_iter().filter(|f| nameless(before, &f.subject) || nameless(after, &f.subject)).collect(),
            counts_hold: false,
        });
    }
    Ok(out)
}

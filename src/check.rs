//! The agent settings kept in one project, and what a change to them adds.
//! Reads that folder and nothing else on this computer.
use crate::model::*;
use crate::read::Reader;
use crate::rules::{reading_order, Item};
use crate::scan::{scan_with_raw, Options, Raw};
use crate::words::{self, count, plain_path};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct Problem {
    pub id: String,
    pub agent: &'static str,
    pub file: String,
    /// Where the entry starts, when only one line can be it.
    pub line: Option<usize>,
    pub title: String,
    pub found: String,
    pub matters: String,
    pub change: String,
    pub limit: String,
    pub findings: Vec<Finding>,
}

/// Something Reach couldn't check or judge.
#[derive(Debug, Serialize)]
pub struct Unfinished {
    pub file: String,
    pub what: String,
    pub why: String,
    /// The older version had the same gap.
    pub already_there: bool,
}

#[derive(Debug, Serialize)]
pub struct Check {
    pub schema: &'static str,
    /// Whether there was an older version to compare with.
    pub compared: bool,
    pub settings_files: usize,
    pub problems: Vec<Problem>,
    /// Findings the older version had too. They don't fail the check.
    pub already_there: usize,
    pub unfinished: Vec<Unfinished>,
}

impl Check {
    pub fn exit(&self) -> i32 {
        match (self.problems.is_empty(), self.unfinished.iter().all(|u| u.already_there)) {
            (false, _) => 4,
            (_, false) => 3,
            _ => 0,
        }
    }
}

/// One version of the project: what Reach made of it, and what was written.
struct Version<'a> {
    folder: &'a Path,
    snap: Snapshot,
    raw: Raw,
}

impl<'a> Version<'a> {
    fn new(folder: &'a Path) -> Self {
        let (snap, raw) = scan_with_raw(&Options::folder(folder.to_path_buf()));
        Version { folder, snap, raw }
    }

    /// The value in the file behind one stored setting.
    fn value(&self, s: &Setting) -> Option<&Value> {
        let file = self.raw.files.get(&s.source)?;
        let table = match &s.profile {
            Some(p) => file.get("profiles")?.get(p)?.as_object()?,
            None => file,
        };
        match s.key.as_str() {
            "permission_mode" | "bash_allow" => table.get("permissions")?.get(written(&s.key)),
            key => table.get(written(key)),
        }
    }

    /// Every deny and ask rule in the project's Claude Code settings.
    fn limits(&self) -> Vec<&Value> {
        let lists = self.raw.files.values().filter_map(|f| f.get("permissions"));
        lists.flat_map(|p| [p.get("deny"), p.get("ask")]).flatten().filter_map(Value::as_array).flatten().collect()
    }

    fn profile(&self, source: &str) -> Option<&str> {
        self.raw.files.get(source)?.get("profile")?.as_str()
    }

    /// Whether this version has the same entry, written the same way. A name
    /// alone proves nothing: what it runs, or the secret in it, may have changed.
    fn same_entry(&self, was: &Version, id: &str) -> bool {
        if let Some(now) = self.raw.entries.get(id) {
            return was.raw.entries.get(id) == Some(now);
        }
        match (self.snap.setting(id), was.snap.setting(id)) {
            (Some(now), Some(old)) => self.value(now).is_some_and(|v| was.value(old) == Some(v)),
            _ => false,
        }
    }

    fn had(&self, was: &Version, f: &Finding) -> bool {
        if was.snap.finding(&f.id).is_none() {
            return false;
        }
        let Some(s) = self.snap.setting(&f.subject) else { return self.same_entry(was, &f.subject) };
        // The rule says what was found. These say what still limits it.
        match f.rule {
            Rule::ClaudeShell => {
                let now = self.limits();
                was.limits().iter().all(|l| now.contains(l))
            }
            _ if s.profile.is_some() && s.profile.as_deref() == self.profile(&s.source) => was.profile(&s.source) == s.profile.as_deref(),
            _ => true,
        }
    }

    /// An unread file is the same one only if its bytes are, or if it is the
    /// same link. What a link leads to isn't read, so that can't be compared.
    fn same_file(&self, was: &Version, rel: &Path) -> bool {
        let link = |v: &Version| {
            let steps: Vec<_> = rel.components().collect();
            (1..=steps.len()).find_map(|n| {
                let part: PathBuf = steps[..n].iter().collect();
                std::fs::read_link(v.folder.join(&part)).ok().map(|to| (part, to))
            })
        };
        match (link(self), link(was)) {
            (Some(a), Some(b)) => a == b,
            (None, None) => {
                let read = |v: &Version| Reader::default().text(v.folder, rel).ok();
                read(self).is_some_and(|t| read(was) == Some(t))
            }
            _ => false,
        }
    }
}

/// The line that starts this entry, or `None` when it isn't clear which one does.
fn line_of(text: &str, toml: bool, name: &str, table: bool) -> Option<usize> {
    let json = serde_json::to_string(name).ok()?;
    let starts = |l: &str| {
        let l = l.trim();
        match (toml, table) {
            (true, true) => l.strip_prefix("[mcp_servers.").and_then(|r| r.split_once(']')).is_some_and(|(r, _)| r == name || r == json),
            (true, false) => l.strip_prefix(name).is_some_and(|r| r.trim_start().starts_with('=')),
            _ => l.match_indices(&json).any(|(i, m)| l[i + m.len()..].trim_start().starts_with(':')),
        }
    };
    let mut lines = text.lines().enumerate().filter(|(_, l)| starts(l)).map(|(i, _)| i + 1);
    let first = lines.next();
    if lines.next().is_some() { None } else { first }
}

/// The name a stored setting has in the file.
fn written(key: &str) -> &str {
    match key {
        "permission_mode" => "defaultMode",
        "bash_allow" => "allow",
        "project_servers" => "enableAllProjectMcpServers",
        "hooks" => "disableAllHooks",
        other => other,
    }
}

/// `shown_in` is the folder's place in the repository, for naming files.
pub fn check(folder: &Path, base: Option<&Path>, shown_in: &Path) -> Check {
    let version = Version::new(folder);
    let base = base.map(Version::new);
    let now = &version.snap;
    let reader = Reader::default();
    let rel = |source: &str| now.coverage.iter().find(|c| c.source == source).map(|c| PathBuf::from(c.location.trim_start_matches("<workspace>/"))).unwrap_or_default();
    let file = |source: &str| shown_in.join(rel(source)).to_string_lossy().into_owned();
    let line = |f: &Finding| {
        let rel = rel(&f.source);
        let text = reader.text(folder, &rel).ok()?;
        let toml = rel.extension().is_some_and(|e| e == "toml");
        match (now.server(&f.subject), now.setting(&f.subject)) {
            (Some(s), _) => line_of(&text, toml, s.label.as_deref()?, true),
            (_, Some(s)) => line_of(&text, toml, written(&s.key), false),
            _ => None,
        }
    };

    let mut problems = vec![];
    for it in reading_order(&now.derived) {
        let ids: Vec<&String> = match &it {
            Item::Pair(g) => g.findings.iter().collect(),
            Item::One(f) => vec![&f.id],
        };
        let findings: Vec<&Finding> = ids.into_iter().filter_map(|id| now.finding(id)).collect();
        let old = |f: &&Finding| base.as_ref().is_some_and(|b| version.had(b, f));
        let Some(first) = findings.first().filter(|_| !findings.iter().all(old)) else { continue };
        let w = words::item(now, &it);
        let mut change = w.change;
        if matches!(&it, Item::Pair(g) if g.kind == GroupKind::SecretWithMutablePackage) {
            change.push_str(" If it was ever committed, replace the secret too: it stays in the Git history.");
        }
        problems.push(Problem {
            id: it.id().into(),
            agent: now.coverage.iter().find(|c| c.source == first.source).and_then(|c| c.family).map(words::family).unwrap_or_default(),
            file: file(&first.source),
            line: line(first),
            title: w.title,
            found: w.found,
            matters: w.matters,
            change,
            limit: w.limit,
            findings: findings.into_iter().cloned().collect(),
        });
    }
    let already_there = now.derived.findings.iter().filter(|f| !problems.iter().any(|p| p.findings.contains(f))).count();

    let mut unfinished: Vec<Unfinished> = now
        .incomplete()
        .map(|c| Unfinished {
            file: file(&c.source),
            what: "this file".into(),
            why: c.reason.map(words::reason).unwrap_or("it couldn’t be read").into(),
            already_there: base.as_ref().is_some_and(|b| b.snap.incomplete().any(|x| x.source == c.source && x.reason == c.reason) && version.same_file(b, &rel(&c.source))),
        })
        .collect();
    unfinished.extend(now.derived.gaps.iter().map(|g| {
        let (what, why) = words::gap(now, g);
        // The place is named beside it already.
        let what = what.rsplit_once(" (").map_or(what.clone(), |(w, _)| w.into());
        Unfinished { file: file(&g.source), what, why, already_there: base.as_ref().is_some_and(|b| b.snap.derived.gaps.contains(g) && version.same_entry(b, &g.subject)) }
    }));
    // Only so many are shown, and what this change brings comes first.
    unfinished.sort_by_key(|u| u.already_there);
    Check {
        schema: "worldline.reach.check.v1",
        compared: base.is_some(),
        settings_files: now.coverage.iter().filter(|c| c.status != Status::Absent).count(),
        problems,
        already_there,
        unfinished,
    }
}

/// The result in one sentence. Never says all is well when something wasn't checked.
pub fn verdict(c: &Check) -> String {
    let n = c.problems.len();
    let (old, new): (Vec<_>, Vec<_>) = c.unfinished.iter().partition(|u| u.already_there);
    let things = |n: usize| count(n, "thing", "things");
    match (n, new.len(), c.compared) {
        (0, 0, _) if c.settings_files == 0 => "This project has no agent settings in the places Reach checks.".into(),
        (0, 0, _) if !old.is_empty() => format!("Reach flagged nothing in this change, but it couldn’t check {}.", things(old.len())),
        (0, 0, true) => "Reach flagged nothing in this change.".into(),
        (0, 0, false) => "Reach flagged nothing in this project’s agent settings.".into(),
        (0, open, true) => format!("Reach couldn’t check {} in this change.", things(open)),
        (0, open, false) => format!("Reach couldn’t check {} in this project.", things(open)),
        (_, _, true) => format!("Reach found {} to look at in the agent settings this change adds or edits.", things(n)),
        (_, _, false) => format!("Reach found {} to look at in this project’s agent settings.", things(n)),
    }
}

/// What the older version had too. It doesn't fail the check, but it isn't hidden.
pub fn earlier(c: &Check) -> Option<String> {
    let old = c.unfinished.iter().filter(|u| u.already_there).count();
    let mut said = vec![];
    if c.already_there > 0 {
        said.push(format!("{} already there before this change.", count(c.already_there, "finding was", "findings were")));
    }
    if old > 0 {
        said.push(format!("Reach couldn’t check {} before this change either.", count(old, "thing", "things")));
    }
    (!said.is_empty()).then(|| said.join(" "))
}

/// A GitHub Actions message. Everything outside the fixed parts is escaped, so
/// a name in a settings file can't end the message or start another command.
fn command(level: &str, file: &str, line: Option<usize>, title: &str, body: &str) -> String {
    let data = |s: &str| s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    let field = |s: &str| data(s).replace(':', "%3A").replace(',', "%2C");
    let line = line.map(|n| format!(",line={n}")).unwrap_or_default();
    format!("::{level} file={}{line},title={}::{}\n", field(file), field(title), data(body))
}

/// GitHub shows ten of each level for one step, and drops a summary over 1 MB.
const SHOWN: usize = 10;
const LISTED: usize = 50;

pub fn github(c: &Check) -> String {
    let mut o = String::new();
    for p in c.problems.iter().take(SHOWN) {
        o.push_str(&command("error", &p.file, p.line, &p.title, &format!("{}\n\n{}", p.matters, p.change)));
    }
    for u in c.unfinished.iter().take(SHOWN) {
        o.push_str(&command("warning", &u.file, None, "Reach couldn’t check this", &format!("Not checked: {}. {}.", words::plain(&u.what), words::capital(&u.why))));
    }
    o.push_str(&format!("{}\n", verdict(c)));
    o
}

/// Every punctuation mark is escaped, so names can't become links, images or tags.
fn md(s: &str) -> String {
    let escaped: String = s.chars().flat_map(|c| c.is_ascii_punctuation().then_some('\\').into_iter().chain([c])).collect();
    // An escaped @ can still become a mail link. An empty comment after it stops that.
    escaped.replace('@', "@<!-- -->")
}

pub fn markdown(c: &Check) -> String {
    let mut o = format!("### Worldline Reach\n\n{}\n", md(&verdict(c)));
    let more = |n: usize| if n > LISTED { format!("\nAnd {} more.\n", n - LISTED) } else { String::new() };
    for p in c.problems.iter().take(LISTED) {
        let at = p.line.map(|n| format!(", line {n}")).unwrap_or_default();
        o.push_str(&format!("\n**{}**\n\n{} · {}{at}\n\n{}\n\n**Fix:** {}\n", md(&p.title), p.agent, md(&plain_path(&p.file)), md(&p.matters), md(&p.change)));
    }
    o.push_str(&more(c.problems.len()));
    if !c.unfinished.is_empty() {
        o.push_str("\n**Not checked**\n\n");
        for u in c.unfinished.iter().take(LISTED) {
            o.push_str(&format!("- {}: {}\\. {}\\.\n", md(&plain_path(&u.file)), md(&u.what), md(&words::capital(&u.why))));
        }
        o.push_str(&more(c.unfinished.len()));
    }
    if let Some(e) = earlier(c) {
        o.push_str(&format!("\n{}\n", md(&e)));
    }
    o.push_str("\nReach read this project’s agent settings files. It didn’t start any tool or look up any package.\n");
    o
}

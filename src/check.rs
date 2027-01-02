//! The agent settings kept in one project, and what a change to them adds.
//! Reads that folder and nothing else on this computer.
use crate::model::*;
use crate::read::Reader;
use crate::rules::{reading_order, Item};
use crate::scan::{kept, scan_with_raw, Options, Raw};
use crate::words::{self, count, plain_path};
use serde::Serialize;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
pub struct Problem {
    pub id: String,
    pub agent: &'static str,
    /// The tool or profile, as the file names it.
    pub name: Option<String>,
    pub file: String,
    /// Where the entry starts, when only one line can be it.
    pub line: Option<usize>,
    pub title: String,
    pub found: String,
    pub matters: String,
    pub change: String,
    pub limit: String,
    pub findings: Vec<Finding>,
    /// The paired group kind, when this problem combines two findings.
    #[serde(skip)]
    pub(crate) group: Option<GroupKind>,
    /// The settings that hold a secret.
    #[serde(skip)]
    secret_in: String,
}

/// Something Reach couldn't check or judge.
#[derive(Debug, Serialize)]
pub struct Unfinished {
    /// The tool or profile, as the file names it.
    pub name: Option<String>,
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
        self.at(&s.source, s.profile.as_deref(), &s.key)
    }

    /// One Codex profile, by the name Reach keeps for it.
    fn profile(&self, source: &str, name: &str) -> Option<&Map<String, Value>> {
        let all = self.raw.files.get(source)?.get("profiles")?.as_object()?;
        all.iter().enumerate().find(|(i, (n, _))| kept(n, *i) == name)?.1 .1.as_object()
    }

    fn at(&self, source: &str, profile: Option<&str>, key: &str) -> Option<&Value> {
        let table = match profile {
            Some(p) => self.profile(source, p)?,
            None => self.raw.files.get(source)?,
        };
        match key {
            "permission_mode" | "bash_allow" => table.get("permissions")?.get(written(key)),
            key => table.get(written(key)),
        }
    }

    /// The profile Codex is told to use, by the name Reach keeps for it.
    fn chosen(&self, source: &str) -> Option<String> {
        let file = self.raw.files.get(source)?;
        let name = file.get("profile")?.as_str()?;
        let i = file.get("profiles").and_then(Value::as_object).and_then(|p| p.keys().position(|k| k == name));
        Some(i.map_or(name.into(), |i| kept(name, i)))
    }

    /// Where the value in use for this setting is written, and the value. `None`
    /// when a profile kept in another file decides.
    fn in_use(&self, s: &Setting) -> Option<((String, Option<String>), &Value)> {
        let from = |source: &str, profile: Option<String>| Some(((source.to_string(), profile.clone()), self.at(source, profile.as_deref(), &s.key)?));
        if CLAUDE.contains(&s.source.as_str()) {
            return CLAUDE.iter().find_map(|c| from(c, None));
        }
        let chosen = self.chosen(&s.source);
        if let Some(p) = &chosen {
            self.profile(&s.source, p)?;
        }
        chosen.and_then(|p| from(&s.source, Some(p))).or_else(|| from(&s.source, None))
    }

    /// The deny or ask rules in each of the project's Claude Code settings files.
    fn limits(&self, list: &str) -> Vec<Vec<&str>> {
        let files = CLAUDE.iter().filter_map(|c| self.raw.files.get(*c)?.get("permissions")?.get(list)?.as_array());
        files.map(|rules| rules.iter().filter_map(Value::as_str).map(str::trim).collect()).collect()
    }

    /// Whether every rule that limited Claude Code before still does, and as
    /// firmly: a deny rule replaced by an ask rule doesn't count.
    fn still_limited(&self, was: &Version) -> bool {
        let (deny, ask) = (self.limits("deny"), self.limits("ask"));
        let kept = |list: &str, by: &[&Vec<&str>]| {
            was.limits(list).iter().all(|old| (0..old.len()).filter(|i| exception(old[*i]).is_none()).all(|i| by.iter().any(|new| holds(new, old[i], &old[i + 1..]))))
        };
        kept("deny", &deny.iter().collect::<Vec<_>>()) && kept("ask", &deny.iter().chain(&ask).collect::<Vec<_>>())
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
        if f.rule == Rule::ClaudeShell {
            return self.still_limited(was);
        }
        match (self.in_use(s), was.in_use(s)) {
            (Some((place, _)), _) if place != (s.source.clone(), s.profile.clone()) => true,
            (Some((_, now)), old) => old.is_some_and(|(_, old)| old == now),
            (None, old) => s.profile.is_some() || (old.is_none() && self.chosen(&s.source) == was.chosen(&s.source)),
        }
    }

    /// Why something written before counts as new.
    fn why_again(&self, was: &Version, f: &Finding) -> Option<&'static str> {
        was.snap.finding(&f.id)?;
        self.snap.setting(&f.subject)?;
        Some(if f.rule == Rule::ClaudeShell { "This change removes or loosens a rule that limited it, and no other rule clearly covers the same things." } else { "This change puts this setting in use." })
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

/// Claude Code's settings in a project. The first one that sets something wins.
const CLAUDE: [&str; 2] = ["claude_code.workspace_local_settings", "claude_code.workspace_settings"];

/// Whether `text` matches a pattern in which `*` stands for anything. `text` can
/// be a pattern too: then everything it matches, the first one matches as well.
fn matches_all(pattern: &str, text: &str) -> bool {
    let Some((start, more)) = pattern.split_once('*') else { return pattern == text };
    let (middle, end) = more.rsplit_once('*').unwrap_or(("", more));
    let Some(mut left) = text.strip_prefix(start).and_then(|t| t.strip_suffix(end)) else { return false };
    middle.split('*').all(|part| left.find(part).map(|at| left = &left[at + part.len()..]).is_some())
}

/// A path rule that starts with `!` opens up what the rules before it, in the
/// same list, had covered. Its tool and path.
fn exception(rule: &str) -> Option<(&str, &str)> {
    let (tool, rest) = rule.split_once('(').filter(|(tool, _)| matches!(*tool, "Read" | "Edit"))?;
    Some((tool, rest.strip_suffix(')').unwrap_or(rest).strip_prefix('!')?))
}

/// Whether a list still covers everything one older rule did. `after` is what
/// followed that rule: its exceptions were there before.
fn holds(list: &[&str], old: &str, after: &[&str]) -> bool {
    // An exception opens only what it names, not what's inside. So an older one
    // counts only if it's the same, or named more, and the rule before it still
    // stops things in the same folder.
    let folder = |rule: &str| {
        let path = rule.split_once('(')?.1.strip_suffix(')')?;
        let path = path.strip_prefix("./").or_else(|| path.strip_prefix("**/")).unwrap_or(path);
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        (name != "**").then(|| folder.to_string())
    };
    let known = |rule: &str, new: &str, (tool, path): (&str, &str)| {
        let wider = |o: &str| o.ends_with(')') && exception(o).is_some_and(|(t, p)| t == tool && !(p.to_string() + path).contains(['/', '?', '[', ']', '\\']) && matches_all(p, path));
        (rule == old || folder(rule).is_some_and(|f| folder(old) == Some(f))) && after.iter().any(|o| *o == new || wider(o))
    };
    let opens = |rule: &str, new: &str| {
        // Exceptions reach only rules for the same tool with a path in the project.
        let reached = |(tool, _): &(&str, &str)| rule.split_once('(').is_some_and(|(t, path)| t == *tool && !path.starts_with(['/', '~']));
        // `./*` stops whole folders. An exception for one opens all that's in it.
        let whole = rule != old && rule.ends_with("(./*)");
        exception(new).filter(reached).is_some_and(|e| whole || !(misses(e.1, old) || known(rule, new, e)))
    };
    (0..list.len()).any(|i| covers(list[i], old) && !list[i + 1..].iter().any(|new| opens(list[i], new)))
}

/// Whether an exception surely leaves alone the one file or folder an older
/// rule names: no name in that rule's path is one the exception could mean.
fn misses(exception: &str, old: &str) -> bool {
    let special = |s: &str| s.contains(['?', '[', ']', '\\']);
    let name = exception.trim_end_matches('/').rsplit('/').next().unwrap_or_default().to_lowercase();
    let Some((_, path)) = old.split_once('(') else { return false };
    let path = path.strip_suffix(')').unwrap_or(path).to_lowercase();
    !special(&name) && !special(&path) && !path.contains('*') && !path.split('/').any(|step| matches_all(&name, step))
}

/// Where a path in a rule starts, and its steps. `None` when it isn't clear.
fn steps(path: &str) -> Option<(&str, Vec<&str>)> {
    let (from, rest) = ["//", "~/", "/", "./"].into_iter().find_map(|f| Some((f, path.strip_prefix(f)?))).unwrap_or(("", path));
    let mut steps: Vec<&str> = rest.split('/').collect();
    if steps.iter().any(|s| matches!(*s, "" | "." | "..")) {
        return None;
    }
    // One name, alone or as `name/**`, is matched in any folder.
    let anywhere = steps.len() == 1 || (steps.len() == 2 && steps[1] == "**");
    steps.dedup_by(|a, b| *a == "**" && *b == "**");
    // At the end, both mean everything in that folder.
    if let Some(last) = steps.last_mut().filter(|s| **s == "**") {
        *last = "*";
    }
    match from {
        // Claude Code's guide isn't clear about `./name`, so it's kept apart.
        "./" if anywhere && steps[0] != "*" => return Some((from, steps)),
        "" | "./" if anywhere => steps.insert(0, "**"),
        "" | "./" => {}
        _ => return Some((from, steps)),
    }
    Some(("", steps))
}

/// Whether one path pattern surely covers all that another does. `*` stays
/// inside one step, `**` is any number of them, and a folder includes its files.
fn covers_path(new: &str, old: &str) -> bool {
    if new.starts_with('!') || new.contains(['?', '[', ']', '{', '}', '\\']) {
        return false;
    }
    let (Some((from, new)), Some((old_from, old))) = (steps(new), steps(old)) else { return false };
    if from != old_from && !(old_from == "./" && from.is_empty() && new[0] == "**") {
        return false;
    }
    let mut left = &old[..];
    new.split(|s| *s == "**").enumerate().all(|(i, part)| {
        let fits = |at: &usize| left.len() >= at + part.len() && part.iter().zip(&left[*at..]).all(|(n, o)| *o != "**" && matches_all(n, o));
        // Only what follows a `**` may start further on.
        let found = (0..=if i == 0 { 0 } else { left.len() }).find(fits);
        found.map(|at| left = &left[at + part.len()..]).is_some()
    })
}

/// Whether one Bash pattern surely covers all that another does.
fn covers_command(new: &str, old: &str) -> bool {
    // `git:*` is another way to write `git *`. Both also match `git` alone.
    let spaced = |t: &str| t.strip_suffix(":*").map_or(t.to_string(), |t| format!("{t} *"));
    let alone = |t: &str| t.strip_suffix(" *").filter(|t| !t.contains('*')).map(str::to_string);
    let (new, old) = (spaced(new), spaced(old));
    let hit = |text: &str| matches_all(&new, text) || alone(&new).as_deref() == Some(text);
    hit(&old) && alone(&old).is_none_or(|old| hit(&old))
}

/// Whether one deny or ask rule surely covers everything another does. When it
/// isn't clear, the answer is no. Follows code.claude.com/docs/en/permissions.
fn covers(new: &str, old: &str) -> bool {
    if new == old {
        return true;
    }
    let (old_tool, old_text) = match old.split_once('(') {
        Some((tool, rest)) => (tool, Some(rest.strip_suffix(')').unwrap_or(rest))),
        None => (old, None),
    };
    let (tool, text) = match new.split_once('(') {
        // Without its closing bracket, there's no telling what a rule does.
        Some((tool, rest)) => match rest.strip_suffix(')') {
            Some(text) => (tool, Some(text)),
            None => return false,
        },
        None => (new, None),
    };
    if text.is_none() || new == "Bash(*)" {
        // A path in a Read or Edit rule is kept from other tools too, so the
        // name of that one tool covers less.
        if old_text.is_some() && matches!(old_tool, "Read" | "Edit") {
            return tool == "*";
        }
        // `mcp__github` is every tool of that server.
        let whole = |t: &str| if t.strip_prefix("mcp__").is_some_and(|s| !s.contains("__") && !s.contains('*')) { format!("{t}__*") } else { t.to_string() };
        return matches_all(&whole(tool), &whole(old_tool));
    }
    let (Some(new), Some(old), true) = (text, old_text, tool == old_tool) else { return false };
    match tool {
        "Read" | "Edit" => covers_path(new, old),
        // Claude Code ignores `Bash(command:…)`.
        "Bash" => !new.trim_start().strip_prefix("command").is_some_and(|r| r.trim_start().starts_with(':')) && covers_command(new, old),
        _ => false,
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
        let again = base.as_ref().and_then(|b| findings.iter().filter(|f| !version.had(b, f)).find_map(|f| version.why_again(b, f)));
        let subject = now.server(&first.subject);
        if matches!(&it, Item::Pair(g) if g.kind == GroupKind::SecretWithMutablePackage) {
            change.push_str(" If it was ever committed, replace the secret too: it stays in the Git history.");
        }
        let group = match &it {
            Item::Pair(g) => Some(g.kind),
            Item::One(_) => None,
        };
        problems.push(Problem {
            id: it.id().into(),
            agent: now.coverage.iter().find(|c| c.source == first.source).and_then(|c| c.family).map(words::family).unwrap_or_default(),
            name: subject.map(words::server_name).or_else(|| now.setting(&first.subject)?.profile.as_deref().map(words::plain)),
            file: file(&first.source),
            line: line(first),
            title: w.title,
            found: w.found,
            matters: again.map_or(w.matters.clone(), |a| format!("{a} {}", w.matters)),
            change,
            limit: w.limit,
            group,
            secret_in: subject.map(words::fields).unwrap_or_default(),
            findings: findings.into_iter().cloned().collect(),
        });
    }
    let already_there = now.derived.findings.iter().filter(|f| !problems.iter().any(|p| p.findings.contains(f))).count();

    let mut unfinished: Vec<Unfinished> = now
        .incomplete()
        .map(|c| Unfinished {
            name: None,
            file: file(&c.source),
            what: "this file".into(),
            why: c.reason.map(words::reason).unwrap_or("it couldn’t be read").into(),
            already_there: base.as_ref().is_some_and(|b| b.snap.incomplete().any(|x| x.source == c.source && x.reason == c.reason) && version.same_file(b, &rel(&c.source))),
        })
        .collect();
    unfinished.extend(now.derived.gaps.iter().map(|g| {
        let (what, why) = words::gap(now, g);
        let tool = now.server(&g.subject).map(words::server_name);
        // The place is named beside it already.
        let start = tool.as_ref().map(|n| format!("the {n} tool")).unwrap_or_default();
        let rest = what.strip_prefix(&start).unwrap_or(&what);
        let what = format!("{start}{}", rest.split_once(" (").map_or(rest, |(w, _)| w));
        let name = tool.or_else(|| now.setting(&g.subject)?.profile.as_deref().map(words::plain));
        Unfinished { name, file: file(&g.source), what, why, already_there: base.as_ref().is_some_and(|b| b.snap.derived.gaps.contains(g) && version.same_entry(b, &g.subject)) }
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

/// On a pull request, the names come from whoever wrote it. Inside a sentence
/// one could read as Reach's own words, so they're left out and shown apart.
impl Problem {
    pub(crate) fn sentences(&self) -> (String, String) {
        let name = self.name.as_deref().unwrap_or_default();
        let title = match (self.title.strip_prefix(&format!("The {name} tool")), self.title.strip_suffix(&format!(" the {name} profile."))) {
            (Some(rest), _) => format!("A tool{rest}"),
            (_, Some(rest)) => format!("{rest} one of its profiles."),
            _ => self.title.clone(),
        };
        (title, self.matters.replace(&format!(" ({})", self.secret_in), ""))
    }
    pub(crate) fn names(&self) -> Vec<(&'static str, &str)> {
        let secret = Some(self.secret_in.as_str()).filter(|s| !s.is_empty());
        self.name.as_deref().map(|n| ("Name in the file", n)).into_iter().chain(secret.map(|s| ("Settings with a secret", s))).collect()
    }
}
impl Unfinished {
    pub(crate) fn sentence(&self) -> String {
        let name = self.name.as_deref().unwrap_or_default();
        let what = self.what.strip_prefix(&format!("the {name} tool")).map_or(self.what.clone(), |rest| format!("a tool{rest}"));
        format!("{what}. {}.", words::capital(&self.why))
    }
}

pub fn github(c: &Check) -> String {
    let mut o = String::new();
    let named = |label: &str, name: &str| format!("\n{label}: {name}");
    for p in c.problems.iter().take(SHOWN) {
        let (title, matters) = p.sentences();
        let names: String = p.names().iter().map(|(l, n)| named(l, n)).collect();
        o.push_str(&command("error", &p.file, p.line, &title, format!("{matters}\n\n{}\n{names}", p.change).trim_end()));
    }
    for u in c.unfinished.iter().take(SHOWN) {
        let name = u.name.as_deref().map(|n| format!("\n{}", named("Name in the file", n))).unwrap_or_default();
        o.push_str(&command("warning", &u.file, None, "Reach couldn’t check this", &format!("Not checked: {}{name}", u.sentence())));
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
        let (title, matters) = p.sentences();
        let names: String = p.names().iter().map(|(l, n)| format!("\n{l}: <code>{}</code>\n", md(n))).collect();
        o.push_str(&format!("\n**{}**\n\n{} · {}{at}\n{names}\n{}\n\n**Fix:** {}\n", md(&title), p.agent, md(&plain_path(&p.file)), md(&matters), md(&p.change)));
    }
    o.push_str(&more(c.problems.len()));
    if !c.unfinished.is_empty() {
        o.push_str("\n**Not checked**\n\n");
        for u in c.unfinished.iter().take(LISTED) {
            let name = u.name.as_deref().map(|n| format!(" Name in the file: <code>{}</code>", md(n))).unwrap_or_default();
            o.push_str(&format!("- {}: {}{name}\n", md(&plain_path(&u.file)), md(&u.sentence())));
        }
        o.push_str(&more(c.unfinished.len()));
    }
    if let Some(e) = earlier(c) {
        o.push_str(&format!("\n{}\n", md(&e)));
    }
    o.push_str("\nReach read this project’s agent settings files. It didn’t start any tool or look up any package.\n");
    o
}

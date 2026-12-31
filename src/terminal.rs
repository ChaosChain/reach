//! What the commands print.
use crate::check::{self, Check};
use crate::compare::Comparison;
use crate::model::*;
use crate::rules::{reading_order, Item};
use crate::share::Share;
use crate::words::{self, capital, count, number, plain, plain_path};
use std::collections::BTreeMap;

pub struct Style {
    pub width: usize,
    pub bold: bool,
}

impl Style {
    fn strong(&self, s: &str) -> String {
        if self.bold { format!("\u{1b}[1m{s}\u{1b}[0m") } else { s.into() }
    }
    fn wrap(&self, text: &str, indent: usize) -> String {
        let room = self.width.saturating_sub(indent).max(24);
        let pad = " ".repeat(indent);
        let (mut out, mut line) = (String::new(), String::new());
        for w in text.split(' ') {
            if !line.is_empty() && line.chars().count() + 1 + w.chars().count() > room {
                out.push_str(&format!("{pad}{line}\n"));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(w);
        }
        out.push_str(&format!("{pad}{line}\n"));
        out
    }
}

/// The shortest start of an ID that names one thing in this scan.
pub fn short_id(s: &Snapshot, id: &str) -> String {
    let all: Vec<&str> = s.derived.findings.iter().map(|f| f.id.as_str()).chain(s.derived.groups.iter().map(|g| g.id.as_str())).collect();
    (10..id.len()).map(|n| &id[..n]).find(|p| all.iter().filter(|x| x.starts_with(p)).count() == 1).unwrap_or(id).to_string()
}

pub fn find<'a>(s: &'a Snapshot, given: &str) -> Option<Item<'a>> {
    let one = |ids: Vec<&'a String>| if given.len() >= 6 && ids.len() == 1 { ids.into_iter().next() } else { None };
    let g = one(s.derived.groups.iter().map(|g| &g.id).filter(|i| i.starts_with(given)).collect());
    if let Some(id) = g {
        return s.derived.groups.iter().find(|x| x.id == *id).map(Item::Pair);
    }
    let f = one(s.derived.findings.iter().map(|f| &f.id).filter(|i| i.starts_with(given)).collect())?;
    s.finding(f).map(Item::One)
}

/// `~/.aws/credentials` style places this account can read, by kind.
pub fn readable(s: &Snapshot) -> (usize, String) {
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for c in s.credentials.iter().filter(|c| c.account_can_read == Some(true)) {
        let k = words::credential_kind(&c.kind);
        match kinds.iter_mut().find(|(n, _)| *n == k) {
            Some((_, n)) => *n += 1,
            None => kinds.push((k, 1)),
        }
    }
    (kinds.iter().map(|k| k.1).sum(), kinds.iter().map(|k| k.0).collect::<Vec<_>>().join(", "))
}

fn header(o: &mut String, st: &Style, what: &str) {
    o.push_str(&format!("{}   {what}\n\n", st.strong("Worldline Reach")));
}

fn unread(o: &mut String, s: &Snapshot, st: &Style) {
    for c in s.incomplete() {
        let why = c.reason.map(words::reason).unwrap_or("it couldn’t be read");
        o.push_str(&st.wrap(&format!("Not checked: {}, because {why}.", plain_path(&c.location)), 2));
    }
    for g in s.derived.gaps.iter().take(5) {
        let (what, why) = words::gap(s, g);
        o.push_str(&st.wrap(&format!("Not known: {what}. {why}."), 2));
    }
    if s.derived.gaps.len() > 5 {
        o.push_str(&format!("  And {} more like these.\n", s.derived.gaps.len() - 5));
    }
}

pub fn check(c: &Check, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "Project check");
    o.push_str(&st.wrap(&check::verdict(c), 0));
    for p in &c.problems {
        let at = p.line.map(|n| format!(":{n}")).unwrap_or_default();
        o.push_str(&format!("\n{}", st.strong(&st.wrap(&p.title, 2))));
        o.push_str(&st.wrap(&format!("{} · {}{at}", p.agent, plain_path(&p.file)), 2));
        o.push('\n');
        o.push_str(&st.wrap(&p.matters, 2));
        o.push_str(&st.wrap(&p.change, 2));
    }
    if !c.unfinished.is_empty() {
        o.push('\n');
    }
    for u in &c.unfinished {
        o.push_str(&st.wrap(&format!("Not checked: {}, {}. {}.", plain_path(&u.file), u.what, words::capital(&u.why)), 2));
    }
    if let Some(e) = check::earlier(c) {
        o.push_str(&format!("\n{}", st.wrap(&e, 0)));
    }
    o
}

/// `again` is the `--workspace` part to repeat in suggested commands.
pub fn summary(s: &Snapshot, st: &Style, again: &str, saved: Option<&str>) -> String {
    let mut o = String::new();
    header(&mut o, st, "Local configuration scan");
    let t = s.derived.totals;
    let mut line = format!(
        "{} · {} · {}",
        count(t.agent_configs, "agent configuration", "agent configurations"),
        count(t.mcp_entries, "MCP entry", "MCP entries"),
        count(t.findings, "finding", "findings")
    );
    if t.incomplete_checks > 0 {
        line.push_str(&format!(" · {}", count(t.incomplete_checks, "check not finished", "checks not finished")));
    }
    o.push_str(&st.wrap(&line, 0));
    o.push('\n');

    let items = reading_order(&s.derived);
    if let Some(first) = items.first() {
        let w = words::item(s, first);
        o.push_str(&format!("{}\n", st.strong("Review first")));
        o.push_str(&st.wrap(&w.title, 2));
        o.push_str(&st.wrap(&w.place, 2));
        o.push('\n');
        o.push_str(&st.wrap(&w.matters, 2));
        o.push_str(&st.wrap(&w.change, 2));
        o.push_str(&format!("\n  reach explain {}{again}\n\n", short_id(s, first.id())));
        let rest = &items[1..];
        if !rest.is_empty() {
            o.push_str(&format!("{}\n", st.strong("Also worth checking")));
            for it in rest.iter().take(2) {
                let w = words::item(s, it);
                o.push_str(&st.wrap(&w.title, 2));
                o.push_str(&st.wrap(&w.place, 2));
                o.push_str(&format!("  reach explain {}{again}\n", short_id(s, it.id())));
            }
            if rest.len() > 2 {
                o.push_str(&format!("  And {} more.\n", number(rest.len() - 2)));
            }
            o.push('\n');
        }
    } else if t.agent_configs == 0 && t.incomplete_checks == 0 {
        o.push_str(&st.wrap("Reach found no agent settings in the locations it checked.", 0));
        o.push_str("  See them with: reach scope\n\n");
    } else {
        o.push_str(&st.wrap("No findings in the settings Reach checked.", 0));
        o.push('\n');
    }

    let (n, kinds) = readable(s);
    if n > 0 {
        o.push_str(&format!("{}\n", st.strong("Within your account’s reach")));
        o.push_str(&st.wrap(&format!("{} where keys are often kept: {kinds}. A tool that runs as you may be able to read them too. Reach didn’t open them.", count(n, "place", "places")), 2));
        o.push('\n');
    }

    if !s.derived.sends.is_empty() {
        o.push_str(&format!("{}\n", st.strong("What your agents send home")));
        for (name, line) in words::sends_lines(s) {
            o.push_str(&st.wrap(&format!("{name} · {line}"), 2));
        }
        let from = saved.map(|p| format!(" --from {p}")).unwrap_or_else(|| again.into());
        o.push_str(&format!("  How to turn it off: reach sends{from}\n\n"));
    }

    o.push_str(&format!("{}\n", st.strong("Scope")));
    let ws = if s.header.workspace_selected { "Your settings, managed settings and the folder you named." } else { "Your settings and managed settings. No folder selected: add --workspace . to include this one." };
    o.push_str(&st.wrap(ws, 2));
    o.push_str(&st.wrap("Reach didn’t run your tools or test their connections.", 2));
    if t.incomplete_checks == 0 {
        o.push_str("  All selected checks finished.\n");
    } else {
        unread(&mut o, s, st);
    }
    match saved {
        Some(path) => o.push_str(&format!("\nSaved privately to {path}. After you change something:\n  reach diff --base {path}{again}\nEvery finding on one page:\n  reach report --from {path} --out report.html\n")),
        None if t.findings > 0 => o.push_str(&format!("\nBefore editing, save a private baseline:\n  reach --save before.json{again}\nThen see every finding on one page:\n  reach report --from before.json --out report.html\n")),
        None => {}
    }
    o
}

/// What each agent's settings say it sends, and how to turn it off.
pub fn sends(s: &Snapshot, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "What your agents send home");
    if s.derived.sends.is_empty() {
        o.push_str(&st.wrap("Reach found none of the agents this covers: Claude Code, Codex, VS Code and Gemini CLI.", 0));
        o.push('\n');
    }
    let mut last = None;
    for x in &s.derived.sends {
        if last != Some(x.family) {
            o.push_str(&format!("{}\n", st.strong(words::family(x.family))));
            last = Some(x.family);
        }
        let w = words::sends(s, x);
        o.push_str(&st.wrap(&format!("{}: {}.", capital(w.what), w.state), 2));
        o.push_str(&st.wrap(&w.detail, 4));
        if let Some(d) = &w.decided {
            o.push_str(&st.wrap(d, 4));
        }
        if let Some((file, text)) = &w.turn_off {
            o.push_str(&st.wrap(&format!("To turn it off, set this {file}:"), 4));
            for l in text.lines() {
                o.push_str(&format!("      {l}\n"));
            }
        }
        if !w.note.is_empty() {
            o.push_str(&st.wrap(w.note, 4));
        }
        o.push('\n');
    }
    let missing = crate::sends::not_covered(s);
    if !missing.is_empty() {
        o.push_str(&st.wrap(&format!("Not covered yet: {}.", missing.iter().map(|f| words::family(*f)).collect::<Vec<_>>().join(", ")), 0));
        o.push('\n');
    }
    o.push_str(&format!("{}\n", st.strong("What Reach can’t tell")));
    for l in words::SENDS_LIMITS {
        o.push_str(&st.wrap(l, 2));
    }
    o
}

pub fn explain(s: &Snapshot, it: &Item, st: &Style, again: &str) -> String {
    let w = words::item(s, it);
    let mut o = String::new();
    o.push_str(&st.strong(st.wrap(&w.title, 0).trim_end()));
    o.push('\n');
    o.push_str(&st.wrap(&w.place, 0));
    for (h, text) in [("What Reach found", &w.found), ("Why it matters", &w.matters), ("What to change", &w.change), ("What Reach can’t tell", &w.limit)] {
        o.push_str(&format!("\n{}\n{}", st.strong(h), st.wrap(text, 2)));
    }
    if let Item::Pair(g) = it {
        o.push_str(&format!("\n{}\n", st.strong("Counts as two findings")));
        for id in &g.findings {
            o.push_str(&format!("  {}\n", short_id(s, id)));
        }
    }
    o.push_str(&format!("\n{}\n", st.strong("Check your change")));
    o.push_str(&st.wrap("Reach never edits a file. Save a baseline before you edit, then compare:", 2));
    o.push_str(&format!("  reach --save before.json{again}\n  reach diff --base before.json{again}\n"));
    o
}

pub fn comparison(before: &Snapshot, after: &Snapshot, c: &Comparison, st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "What changed");
    let remain = match c.findings {
        0 => "None remain.".to_string(),
        n => format!("{} {}.", capital(&number(n)), if n == 1 { "remains" } else { "remain" }),
    };
    let head = match (c.new.len(), c.cleared.len()) {
        (0, 0) if !c.complete() => "Some checks couldn’t be compared.".to_string(),
        (0, n) if !c.complete() => format!("{} cleared. Some checks couldn’t be compared.", capital(&format!("{} {}", number(n), if n == 1 { "finding" } else { "findings" }))),
        (n, k) if !c.complete() => format!("{} new, {} cleared. Some checks couldn’t be compared.", capital(&number(n)), number(k)),
        (0, 0) if c.removed_with_subject.is_empty() => format!("No finding changed. {remain}"),
        (0, 0) => format!("Some findings went with what you removed or turned off. {remain}"),
        (0, n) => format!("{} cleared. {remain}", capital(&format!("{} {}", number(n), if n == 1 { "finding" } else { "findings" }))),
        (n, 0) => format!("{}. {remain}", capital(&format!("{} new {}", number(n), if n == 1 { "finding" } else { "findings" }))),
        (n, k) => format!("{} new, {} cleared. {remain}", capital(&number(n)), number(k)),
    };
    o.push_str(&format!("{}\n\n", st.strong(&head)));
    let mut list = |title: &str, s: &Snapshot, fs: &[Finding]| {
        if !fs.is_empty() {
            o.push_str(&format!("{}\n", st.strong(title)));
            for f in fs {
                let w = words::finding(s, f);
                o.push_str(&st.wrap(&format!("{} ({})", w.title.trim_end_matches('.'), w.place), 2));
            }
            o.push('\n');
        }
    };
    list("New", after, &c.new);
    list("Cleared", before, &c.cleared);
    list("Gone with what you removed or turned off", before, &c.removed_with_subject);
    list("Still there", after, &c.remaining);
    if !c.changed.is_empty() {
        o.push_str(&format!("{}\n", st.strong("Settings that changed")));
        for x in &c.changed {
            o.push_str(&st.wrap(&format!("{} · {}: {} → {}", plain(&x.name), x.what, plain_path(&x.before), plain_path(&x.after)), 2));
        }
        o.push('\n');
    }
    for (title, list) in [("Tools added", &c.added_entries), ("Tools removed", &c.removed_entries)] {
        if !list.is_empty() {
            o.push_str(&format!("{}\n", st.strong(title)));
            for e in list.iter() {
                o.push_str(&st.wrap(&format!("{} ({})", plain(&e.name), plain_path(&e.place)), 2));
            }
            o.push('\n');
        }
    }
    if !c.complete() {
        o.push_str(&format!("{}\n", st.strong("Couldn’t compare")));
        for n in &c.not_compared {
            o.push_str(&st.wrap(&format!("{}: {}.", words::visible(&n.location), n.reason), 2));
        }
        if c.undecided() > 0 {
            o.push_str(&st.wrap(&format!("{} can’t be called new, cleared or remaining.", count(c.undecided(), "finding", "findings")), 2));
        }
        o.push('\n');
    }
    if !c.cleared.is_empty() {
        o.push_str(&st.wrap("A cleared finding means the setting changed. Reach can’t tell whether an exposed secret was replaced, or whether the tool still works.", 0));
    }
    o
}

pub fn share(s: &Share, st: &Style) -> String {
    let (head, lines) = crate::share::lines(s);
    let mut o = String::new();
    header(&mut o, st, "Local configuration scan");
    o.push_str(&format!("{}\n\n", st.strong(&head)));
    for l in lines {
        o.push_str(&st.wrap(&l, 0));
    }
    o
}

pub fn scope(s: &[(Option<Family>, Scope, String, &'static str)], st: &Style) -> String {
    let mut o = String::new();
    header(&mut o, st, "Everything Reach looks at");
    let mut by: BTreeMap<u8, Vec<String>> = BTreeMap::new();
    for (f, scope, place, how) in s {
        let k = match (*how, scope) {
            ("read", Scope::User) => 0,
            ("read", Scope::Managed) => 1,
            ("read", Scope::Workspace) => 2,
            (_, Scope::Workspace) => 4,
            ("name", _) => 5,
            _ => 3,
        };
        by.entry(k).or_default().push(match f {
            Some(f) if k < 3 => format!("{:<15} {place}", words::family(*f)),
            _ => place.clone(),
        });
    }
    let titles = ["Settings it reads", "Settings an administrator can add", "Settings it reads only in a folder you name with --workspace", "Files it checks for but never opens", "Files it checks for in that folder but never opens", "Folders it looks in for claude and codex. It never runs them"];
    for (k, list) in by {
        o.push_str(&format!("{}\n", st.strong(titles[k as usize])));
        for l in list {
            o.push_str(&format!("  {l}\n"));
        }
        o.push('\n');
    }
    o.push_str(&st.wrap("Settings files can contain secrets. Reach reads them in memory. It keeps tool names, packages, hosts, permission settings and what is sent home, and leaves out every value it recognises as a secret. It uses no network and starts no program.", 0));
    o
}

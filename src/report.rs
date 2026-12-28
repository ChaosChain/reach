//! One private HTML file. No script, no outside resource, no clickable value
//! from the scan. Every name is made visible first, then escaped for HTML.
use crate::compare::Comparison;
use crate::model::*;
use crate::rules::{reading_order, Item};
use crate::terminal::{readable, short_id};
use crate::words::{self, capital, count, number, plain, plain_path, Story};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;

const CSS: &str = include_str!("report.css");

fn e(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3)
        .flat_map(|c| {
            let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
            (0..4).map(move |i| if i <= c.len() { A[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' })
        })
        .collect()
}

fn story_body(w: &Story, id: &str) -> String {
    format!(
        "<p class=\"soft small\">{}</p><p>{}</p><p>{}</p><p><b>What to change:</b> {}</p><p class=\"soft small\">{}</p><p class=\"soft small\"><code>{}</code></p>",
        e(&w.place),
        e(&w.found),
        e(&w.matters),
        e(&w.change),
        e(&w.limit),
        e(id)
    )
}

fn open(o: &mut String, title: &str, n: usize, open: bool) {
    let _ = write!(o, "<details{}><summary>{} <span>{n}</span></summary><div>", if open { " open" } else { "" }, e(title));
}

fn list(o: &mut String, title: &str, s: &Snapshot, fs: &[Finding], shown: bool) {
    if fs.is_empty() {
        return;
    }
    open(o, title, fs.len(), shown);
    o.push_str("<ul>");
    for f in fs {
        let w = words::finding(s, f);
        let _ = write!(o, "<li>{}<br><span class=\"soft small\">{}</span></li>", e(&w.title), e(&w.place));
    }
    o.push_str("</ul></div></details>");
}

fn changes(o: &mut String, before: &Snapshot, after: &Snapshot, c: &Comparison) {
    let _ = write!(o, "<h2>What changed since the earlier scan</h2><p class=\"soft\">{} before, {} now.{}</p>", count(c.previous_findings, "finding", "findings"), c.findings, if c.undecided() > 0 { format!(" {} couldn’t be compared.", c.undecided()) } else { String::new() });
    list(o, "New", after, &c.new, true);
    list(o, "Cleared", before, &c.cleared, true);
    list(o, "Gone with what you removed or turned off", before, &c.removed_with_subject, false);
    list(o, "Still there", after, &c.remaining, false);
    if !c.changed.is_empty() {
        open(o, "Settings that changed", c.changed.len(), false);
        o.push_str("<ul>");
        for x in &c.changed {
            let _ = write!(
                o,
                "<li>{} · {}: {} → {}<br><span class=\"soft small\">{}</span></li>",
                e(&plain(&x.name)),
                e(x.what),
                e(&plain_path(&x.before)),
                e(&plain_path(&x.after)),
                e(&plain_path(&x.place))
            );
        }
        o.push_str("</ul></div></details>");
    }
    for (t, l) in [("Tools added", &c.added_entries), ("Tools removed", &c.removed_entries)] {
        if !l.is_empty() {
            open(o, t, l.len(), false);
            o.push_str("<ul>");
            for x in l.iter() {
                let _ = write!(o, "<li>{} <span class=\"soft small\">{}</span></li>", e(&plain(&x.name)), e(&plain_path(&x.place)));
            }
            o.push_str("</ul></div></details>");
        }
    }
    if !c.complete() {
        open(o, "Couldn’t compare", c.not_compared.len(), true);
        o.push_str("<ul>");
        for n in &c.not_compared {
            let _ = write!(o, "<li>{}: {}.</li>", e(&words::visible(&n.location)), e(&n.reason));
        }
        o.push_str("</ul></div></details>");
    }
    if !c.cleared.is_empty() {
        o.push_str("<p class=\"soft small\">A cleared finding means the setting changed. Reach can’t tell whether an exposed secret was replaced, or whether the tool still works.</p>");
    }
}

fn agents(o: &mut String, s: &Snapshot) {
    let mut families: BTreeSet<Family> = s.coverage.iter().filter(|c| matches!(c.status, Status::Checked | Status::Unavailable) && c.source != crate::sources::VS_CODE_SETTINGS).filter_map(|c| c.family).collect();
    families.extend(s.programs.iter().filter(|p| p.found == Found::Yes).map(|p| p.family));
    if families.is_empty() {
        return;
    }
    o.push_str("<h2>Your agents</h2><p class=\"soft\">What each one’s settings say. Settings don’t show whether an agent ran.</p>");
    for f in families {
        let servers: Vec<&Server> = s.servers.iter().filter(|x| x.family == f).collect();
        let settings: Vec<&Setting> = s.settings.iter().filter(|x| x.family == f && !crate::sends::is_key(&x.key)).collect();
        let _ = write!(o, "<details><summary>{} <span>{}</span></summary><div>", words::family(f), count(servers.len(), "tool", "tools"));
        let read: Vec<String> = s.coverage.iter().filter(|c| c.family == Some(f) && c.status == Status::Checked).map(|c| format!("<code>{}</code>", e(&plain_path(&c.location)))).collect();
        let _ = write!(o, "<p class=\"soft small\">Settings read: {}.", if read.is_empty() { "none".into() } else { read.join(", ") });
        if let Some(p) = s.programs.iter().find(|p| p.family == f) {
            o.push_str(if p.found == Found::Yes { " A program with its name is installed." } else { " Reach didn’t find its program in the folders it checks." });
        }
        o.push_str("</p>");
        if !servers.is_empty() {
            o.push_str("<h3>Tools</h3><ul>");
            for x in servers {
                let version = match x.pin {
                    Pin::Fixed => ", exact version",
                    Pin::Mutable => ", version not fixed",
                    _ => "",
                };
                let secret = match x.secret {
                    Secret::Literal => ". A secret is written in its settings",
                    Secret::Reference => ". Its settings point to a secret kept elsewhere",
                    Secret::Unclear => ". Reach couldn’t tell whether a secret is written in its settings",
                    Secret::None => "",
                };
                let off = if x.enabled { "" } else { " Turned off." };
                let _ = write!(o, "<li><b>{}</b>: {}{version}{secret}.{off}</li>", e(&words::server_name(x)), e(&capital(&words::starts(x))));
            }
            o.push_str("</ul>");
        }
        if !settings.is_empty() {
            o.push_str("<h3>Permission settings</h3><ul>");
            for x in settings {
                let profile = x.profile.as_deref().map(|p| format!(" (profile {})", plain(p))).unwrap_or_default();
                let at = s.coverage.iter().find(|c| c.source == x.source).map(|c| plain_path(&c.location)).unwrap_or_default();
                let _ = write!(o, "<li><code>{}</code>: {}{} <span class=\"soft small\">{}</span></li>", e(&x.key), e(&plain(&x.value)), e(&profile), e(&at));
            }
            o.push_str("</ul>");
        }
        o.push_str("</div></details>");
    }
}

fn sends(o: &mut String, s: &Snapshot) {
    if s.derived.sends.is_empty() {
        return;
    }
    o.push_str("<h2>What your agents send home</h2><p class=\"soft\">Usage data and error reports that go to each agent’s maker, from its settings.</p>");
    for (name, line) in words::sends_lines(s) {
        let _ = write!(o, "<details><summary>{} <span>{}</span></summary><div>", e(name), e(&line));
        for x in s.derived.sends.iter().filter(|x| words::family(x.family) == name) {
            let w = words::sends(s, x);
            let _ = write!(o, "<p><b>{}: {}.</b> {}", e(&capital(w.what)), e(&w.state), e(&w.detail));
            if let Some(d) = &w.decided {
                let _ = write!(o, " {}", e(d));
            }
            o.push_str("</p>");
            if let Some((file, text)) = &w.turn_off {
                let _ = write!(o, "<p>To turn it off, set this in {}:</p><pre>{}</pre>", e(file), e(text));
            }
            if !w.note.is_empty() {
                let _ = write!(o, "<p class=\"soft small\">{}</p>", e(w.note));
            }
        }
        o.push_str("</div></details>");
    }
    let missing = crate::sends::not_covered(s);
    if !missing.is_empty() {
        let _ = write!(o, "<p class=\"soft small\">Not covered yet: {}.</p>", missing.iter().map(|f| words::family(*f)).collect::<Vec<_>>().join(", "));
    }
    let _ = write!(o, "<p class=\"soft small\">{}</p>", e(&words::SENDS_LIMITS.join(" ")));
}

pub fn html(s: &Snapshot, change: Option<(&Snapshot, &Comparison)>) -> String {
    let t = s.derived.totals;
    let items = reading_order(&s.derived);
    let style = base64(&Sha256::digest(CSS.as_bytes()));
    let mut o = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-{style}'; base-uri 'none'; form-action 'none'\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>Worldline Reach: private report</title><style>{CSS}</style></head><body><main>"
    );
    let when = s.header.observed_at.get(..16).unwrap_or("").replace('T', " ");
    let _ = write!(
        o,
        "<header><svg width=\"36\" height=\"36\" viewBox=\"0 0 36 36\" fill=\"none\" stroke=\"currentColor\" aria-hidden=\"true\"><circle cx=\"18\" cy=\"18\" r=\"16\" stroke-width=\"1.5\"/><path d=\"M26.7 15.7A9 9 0 1 1 15.7 9.3\" stroke-width=\"3\"/><circle cx=\"18\" cy=\"18\" r=\"2.5\" fill=\"currentColor\" stroke=\"none\"/></svg><p><strong>Worldline Reach</strong>Private report · Local configuration scan · {} UTC</p></header>",
        e(&plain(&when))
    );

    let head = if t.findings > 0 {
        "What needs your attention?"
    } else if t.incomplete_checks > 0 {
        "Some checks didn’t finish"
    } else if t.agent_configs == 0 {
        "Reach found no agent settings in the locations it checked."
    } else {
        "No findings in the settings Reach checked."
    };
    let scope = if s.header.workspace_selected { "Your settings, managed settings and one folder" } else { "Your settings and managed settings, no folder selected" };
    let _ = write!(
        o,
        "<h1>{head}</h1><p class=\"soft\">{} · {} · {}. {scope}.</p>",
        count(t.findings, "finding", "findings"),
        count(t.agent_configs, "agent configuration", "agent configurations"),
        count(t.mcp_entries, "MCP entry", "MCP entries")
    );
    if t.incomplete_checks > 0 {
        let _ = write!(o, "<div class=\"note\"><b>{} didn’t finish. The other results are complete.</b><ul>", capital(&format!("{} {}", number(t.incomplete_checks), if t.incomplete_checks == 1 { "check" } else { "checks" })));
        for c in s.incomplete() {
            let _ = write!(o, "<li><code>{}</code>: {}.</li>", e(&plain_path(&c.location)), c.reason.map(words::reason).unwrap_or("it couldn’t be read"));
        }
        for g in &s.derived.gaps {
            let (what, why) = words::gap(s, g);
            let _ = write!(o, "<li>{}: {}.</li>", e(&capital(&what)), e(&why));
        }
        o.push_str("</ul></div>");
    } else if change.is_some_and(|(_, c)| !c.complete()) {
        o.push_str("<div class=\"note\"><b>Some checks couldn’t be compared with the earlier scan.</b> See below.</div>");
    }
    let ws = if s.header.workspace_selected { " --workspace DIR" } else { "" };
    if let Some(first) = items.first() {
        let w = words::item(s, first);
        let _ = write!(
            o,
            "<section class=\"first\"><h2>{}</h2><p class=\"soft small\">{}</p><p>{}</p><div class=\"step\"><b>Change this first</b>{}</div><div class=\"step\"><b>Then check it</b><pre>reach diff --base YOUR-SAVED-SCAN.json{ws}</pre></div></section>",
            e(&w.title),
            e(&w.place),
            e(&w.matters),
            e(&w.change)
        );
    }
    if let Some((before, c)) = change {
        changes(&mut o, before, s, c);
    }
    if !items.is_empty() {
        o.push_str("<h2>All findings</h2><p class=\"soft\">Findings are about settings. They don’t mean something bad happened.</p>");
        for it in &items {
            let w = words::item(s, it);
            let two = if matches!(it, Item::Pair(_)) { " <span>· two findings</span>" } else { "" };
            let agent = w.place.split(" · ").next().unwrap_or_default();
            let _ = write!(o, "<details><summary>{} <span>{}</span>{two}</summary><div>{}</div></details>", e(&w.title), e(agent), story_body(&w, &short_id(s, it.id())));
        }
    }
    sends(&mut o, s);
    agents(&mut o, s);
    let (n, _) = readable(s);
    if !s.credentials.is_empty() {
        let _ = write!(
            o,
            "<h2>Where keys are often kept</h2><p>Reach found {}, and your account can read {}. A tool that runs as you may be able to read them too, unless something limits it. Reach didn’t open any of them, so it can’t tell whether they hold a key.</p>",
            count(s.credentials.len(), "place", "places"),
            match (n, s.credentials.len()) {
                (0, _) => "none of them".to_string(),
                (1, 1) => "it".into(),
                (a, b) if a == b => "all of them".into(),
                _ => number(n),
            }
        );
        open(&mut o, "See the places", s.credentials.len(), false);
        o.push_str("<ul>");
        for c in &s.credentials {
            let can = match c.account_can_read {
                Some(true) => "your account can read it",
                Some(false) => "your account can’t read it",
                None => "Reach couldn’t tell whether your account can read it",
            };
            let _ = write!(o, "<li><code>{}</code> <span class=\"soft small\">{}, {can}</span></li>", e(&plain_path(&c.location)), words::credential_kind(&c.kind));
        }
        o.push_str("</ul></div></details>");
    }
    if !s.derived.destinations.is_empty() {
        o.push_str("<h2>Where tools may connect</h2><p class=\"soft\">These settings list destinations. Reach didn’t test any connection.</p>");
        for (kind, title, note) in [(HostKind::Configured, "Named in your settings", ""), (HostKind::Possible, "Possible destinations", "<p class=\"soft small\">Guessed from the package name.</p>")] {
            let l: Vec<&Destination> = s.derived.destinations.iter().filter(|d| d.kind == kind).collect();
            if l.is_empty() {
                continue;
            }
            open(&mut o, title, l.len(), false);
            let _ = write!(o, "{note}<ul>");
            for d in l {
                let names: Vec<String> = d.servers.iter().filter_map(|i| s.server(i)).map(words::server_name).collect();
                let _ = write!(o, "<li><code>{}</code> <span class=\"soft small\">{}</span></li>", e(&plain(&d.host)), e(&names.join(", ")));
            }
            o.push_str("</ul></div></details>");
        }
    }
    o.push_str("<footer>Private: this page can include tool names and internal hosts. To share a result, use <code>reach share</code>, which shows counts only. Reach read settings on this computer. It didn’t run your tools, test a connection or send anything.</footer></main></body></html>\n");
    o
}

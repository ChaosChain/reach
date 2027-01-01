use reach::compare::{self, Comparison, Mismatch};
use reach::model::*;
use reach::read::{self, Miss, Reader};
use reach::terminal::{self, Style};
use reach::{card, check, report, sarif, scan, sends, share, sources, words};
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

const HELP: &str = "Worldline Reach: see what you gave your AI agents’ tools access to.
Reads settings on this computer. Runs nothing, sends nothing.

  reach [scan] [--workspace DIR] [--save FILE] [--json]
  reach explain ID [--from FILE | --workspace DIR] [--json]
  reach sends [--from FILE | --workspace DIR] [--json]   what your agents send home
  reach check [--workspace DIR] [--base DIR] [--json | --github | --markdown | --sarif] [--out FILE]
                              one project’s own settings, or what a change adds
  reach diff --base FILE [--from FILE | --workspace DIR] [--json]
  reach report --from FILE [--base FILE] --out FILE.html
  reach share --from FILE [--base FILE] [--json | --out FILE.png]
  reach scope [--json]        everything Reach looks at
  reach --version

  --workspace DIR   also check the agent settings in this folder
  --save, --out     write a new file; an existing one is never replaced

Exit codes: 0 done, 1 failed, 2 wrong use or unusable file, 3 done in part,
4 reach check found something
";

struct Stop {
    exit: i32,
    code: String,
    message: String,
}
type Run<T> = Result<T, Stop>;
fn stop<T>(exit: i32, code: &str, message: impl Into<String>) -> Run<T> {
    Err(Stop { exit, code: code.into(), message: message.into() })
}
fn usage<T>(message: impl Into<String>) -> Run<T> {
    stop(2, "usage", message)
}

#[derive(Default)]
struct Args {
    command: String,
    id: Option<String>,
    workspace: Option<String>,
    save: Option<String>,
    from: Option<String>,
    base: Option<String>,
    out: Option<String>,
    json: bool,
    github: bool,
    markdown: bool,
    sarif: bool,
    help: bool,
}

fn parse(raw: Vec<String>) -> Run<Args> {
    let mut a = Args { command: "scan".into(), ..Args::default() };
    let (first, alone) = (raw.first().cloned(), raw.len() == 1);
    let mut it = raw.into_iter().peekable();
    let allowed: &[&str] = match first.as_deref() {
        Some("--version" | "-V") if alone => {
            a.command = "version".into();
            return Ok(a);
        }
        Some(c) if !c.starts_with('-') => {
            a.command = it.next().unwrap_or_default();
            match a.command.as_str() {
                "scan" => &["--workspace", "--save", "--json"],
                "explain" => &["--from", "--workspace", "--json"],
                "sends" => &["--from", "--workspace", "--json"],
                "check" => &["--workspace", "--base", "--json", "--github", "--markdown", "--sarif", "--out"],
                "diff" => &["--base", "--from", "--workspace", "--json"],
                "report" => &["--from", "--base", "--out"],
                "share" => &["--from", "--base", "--json", "--out"],
                "scope" => &["--json"],
                other => return usage(format!("There is no command called {}. See reach --help.", words::plain(other))),
            }
        }
        _ => &["--workspace", "--save", "--json"],
    };
    while let Some(x) = it.next() {
        let (name, inline) = match x.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (x.clone(), None),
        };
        if matches!(name.as_str(), "--help" | "-h") && inline.is_none() {
            a.help = true;
            continue;
        }
        if !name.starts_with('-') && a.command == "explain" && a.id.is_none() {
            a.id = Some(x);
            continue;
        }
        if !allowed.contains(&name.as_str()) {
            return usage(format!("reach {} doesn’t take {}. See reach --help.", a.command, words::plain(&name)));
        }
        let switch = match name.as_str() {
            "--json" => Some(&mut a.json),
            "--github" => Some(&mut a.github),
            "--markdown" => Some(&mut a.markdown),
            "--sarif" => Some(&mut a.sarif),
            _ => None,
        };
        if let Some(on) = switch {
            if *on || inline.is_some() {
                return usage(format!("Use {name} once, with no value."));
            }
            *on = true;
            continue;
        }
        let slot = match name.as_str() {
            "--workspace" => &mut a.workspace,
            "--save" => &mut a.save,
            "--from" => &mut a.from,
            "--base" => &mut a.base,
            _ => &mut a.out,
        };
        if slot.is_some() {
            return usage(format!("{name} was given twice."));
        }
        *slot = match inline.or_else(|| it.next_if(|v| !v.starts_with("--"))) {
            Some(v) if !v.is_empty() => Some(v),
            _ => return usage(format!("{name} needs a value.")),
        };
    }
    if a.help {
        return Ok(a);
    }
    if a.from.is_some() && a.workspace.is_some() {
        return usage("Use --from or --workspace, not both. A saved scan already has its own scope.");
    }
    match a.command.as_str() {
        "check" if usize::from(a.json) + usize::from(a.github) + usize::from(a.markdown) + usize::from(a.sarif) > 1 => usage("Use one of --json, --github, --markdown or --sarif."),
        "explain" if a.id.is_none() => usage("Which finding? Use reach explain with an ID from reach."),
        "diff" if a.base.is_none() => usage("reach diff needs --base with an earlier saved scan."),
        "report" if a.from.is_none() || a.out.is_none() => usage("reach report needs --from with a saved scan and --out with a new file name."),
        "share" if a.from.is_none() => usage("reach share needs --from with a saved scan."),
        "share" if a.json && a.out.is_some() => usage("Use --json or --out, not both."),
        _ => Ok(a),
    }
}

fn workspace(given: Option<&String>) -> Run<Option<PathBuf>> {
    let Some(w) = given else { return Ok(None) };
    let bad = |why: &str| stop(2, "workspace_unusable", format!("Reach can’t use that folder: {why}. Nothing was scanned."));
    match read::resolved_directory(Path::new(w), true) {
        Ok(p) => Ok(Some(p)),
        Err(Miss::Refused(Reason::SymlinkSkipped)) => bad("its path includes a link. Give the real folder"),
        Err(_) => bad("choose a readable folder outside Git metadata"),
    }
}

fn fresh(ws: Option<PathBuf>) -> Run<Snapshot> {
    match scan::Options::from_environment(ws) {
        Ok(o) => Ok(scan::scan(&o)),
        Err(code) => stop(1, code, "Reach couldn’t use your home folder. Check the HOME setting, and that its path has no links."),
    }
}

/// Reads one saved scan. Refuses links, and refuses key files before opening.
fn saved(path: &str) -> Run<Snapshot> {
    let refuse = |why: &str| stop(2, "saved_scan_unusable", format!("{}: {why}", words::plain_path(path)));
    let Ok(p) = read::checked_path(Path::new(path)) else { return refuse("Reach doesn’t open Git state.") };
    let Some(name) = p.file_name() else { return refuse("this isn’t a file name.") };
    let Some(Ok(folder)) = p.parent().map(read::real_path) else { return refuse("its folder is a link. Give the real folder.") };
    let full = folder.join(name);
    // Mac disks ignore case, so .NETRC is .netrc.
    let n = name.to_string_lossy().to_lowercase();
    let lower = PathBuf::from(full.to_string_lossy().to_lowercase());
    let key_folder = [".ssh", ".aws", ".kube", ".azure", ".docker", "gcloud", "gh"].iter().any(|d| lower.parent().is_some_and(|f| f.components().any(|c| c.as_os_str() == *d)));
    let key_file = sources::CREDENTIALS.iter().any(|(_, rel)| lower.ends_with(rel) || Path::new(rel).file_name().is_some_and(|f| f == n.as_str() && f != "config.json" && f != "config"));
    if key_folder || key_file || sources::is_ssh_key_name(&n) || sources::is_env_name(&n) {
        return refuse("Reach doesn’t open files where keys are kept.");
    }
    let text = match Reader::default().text(&folder, Path::new(name)) {
        Ok(t) => t,
        Err(Miss::Absent) => return refuse("it wasn’t found."),
        Err(Miss::Refused(r)) => return refuse(&format!("{}.", words::reason(r))),
    };
    compare::load(&text).or_else(|m| stop(2, &name_of(&m), m.words()))
}

fn compared(before: &Snapshot, after: &Snapshot) -> Run<Comparison> {
    compare::compare(before, after).or_else(|m: Mismatch| stop(2, &name_of(&m), m.words()))
}

/// Keep the directory descriptor for both creation and failure cleanup.
fn output_target(path: &str) -> Run<(std::os::fd::OwnedFd, std::ffi::CString)> {
    use std::os::unix::ffi::OsStrExt;
    let invalid = || Stop {
        exit: 1, code: "output_not_created".into(),
        message: format!("{} couldn’t be created. Choose a real folder outside Git metadata, with no links in its path.", words::plain_path(path)),
    };
    let p = read::checked_path(Path::new(path)).map_err(|_| invalid())?;
    let dir = read::directory(p.parent().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let name = std::ffi::CString::new(p.file_name().ok_or_else(invalid)?.as_bytes()).map_err(|_| invalid())?;
    Ok((dir, name))
}

fn output_exists(path: &str) -> Run<()> {
    stop(1, "output_exists", format!("{} already exists. Reach never replaces a file. Choose another name.", words::plain_path(path)))
}

/// Creates a new file only you can read. Never replaces one.
fn write_new(path: &str, bytes: &[u8]) -> Run<()> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;
    let shown = words::plain_path(path);
    let (dir, name) = output_target(path)?;
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    // SAFETY: the parent and NUL-terminated name live through openat. Pass
    // the promoted mode argument required for variadic O_CREAT on macOS.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600 as libc::c_uint) };
    if fd < 0 {
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::AlreadyExists {
            return output_exists(path);
        }
        return stop(1, "output_not_created", format!("{shown} couldn’t be created. Check that you can write to its folder."));
    }
    // SAFETY: openat returned a new descriptor owned solely by this File.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    if f.write_all(bytes).and_then(|()| f.sync_all()).is_err() {
        // Do not remove a replacement if the original was renamed.
        if let Ok(m) = f.metadata() {
            if read::entry_identity(&dir, &name) == Ok((m.dev() as _, m.ino() as _)) {
                // SAFETY: both the parent descriptor and name remain live.
                unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
            }
        }
        return stop(1, "output_not_written", format!("{shown} couldn’t be written in full."));
    }
    Ok(())
}

fn check_free(path: Option<&String>) -> Run<()> {
    let Some(path) = path else { return Ok(()) };
    let (dir, name) = output_target(path)?;
    // O_EXCL at creation remains authoritative if the name changes later.
    if read::entry_identity(&dir, &name).is_ok() {
        return output_exists(path);
    }
    Ok(())
}

fn say(text: &str) -> Run<()> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(_) => stop(1, "output_closed", ""),
    }
}
fn json_text(v: &impl serde::Serialize) -> Run<String> {
    match serde_json::to_string_pretty(v) {
        Ok(s) => Ok(format!("{}\n", visible_json(&s))),
        Err(_) => stop(1, "output_failed", "The result couldn’t be written as JSON."),
    }
}
fn say_json(v: &impl serde::Serialize) -> Run<()> {
    say(&json_text(v)?)
}

/// Writes invisible and direction-changing characters as JSON escapes.
fn visible_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && words::hidden(c) {
            for u in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn quoted(s: &str, stand_in: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+@:,".contains(c)) && !s.starts_with('-') {
        s.into()
    } else if s.starts_with('-') || s.contains('\'') || words::plain_path(s) != s {
        stand_in.into()
    } else {
        format!("'{s}'")
    }
}

fn style() -> Style {
    let tty = std::io::stdout().is_terminal();
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `size` is a valid winsize for the call to fill in.
    let ok = tty && unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) } == 0 && size.ws_col > 0;
    let width = if ok { usize::from(size.ws_col).clamp(32, 88) } else { 80 };
    let dumb = std::env::var_os("TERM").is_some_and(|t| t == "dumb");
    Style { width, bold: tty && !dumb && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()) }
}

fn run(a: &Args) -> Run<i32> {
    let st = style();
    let again = a.workspace.as_ref().map(|w| format!(" --workspace {}", quoted(w, "DIR"))).unwrap_or_default();
    let part = |s: &Snapshot| if s.derived.totals.incomplete_checks > 0 { 3 } else { 0 };
    if a.help {
        return say(HELP).map(|()| 0);
    }
    match a.command.as_str() {
        "version" => say(&format!("reach {VERSION}\n")).map(|()| 0),
        "scope" => {
            let places = manifest();
            if a.json {
                let rows: Vec<_> = places.iter().map(|(f, s, p, how)| json!({"family": f, "scope": s, "location": p, "how": how})).collect();
                say_json(&json!({"schema": "worldline.reach.scope.v1", "places": rows}))?;
            } else {
                say(&terminal::scope(&places, &st))?;
            }
            Ok(0)
        }
        "scan" => {
            check_free(a.save.as_ref())?;
            let s = fresh(workspace(a.workspace.as_ref())?)?;
            if let Some(p) = &a.save {
                let text = visible_json(&serde_json::to_string_pretty(&s).unwrap_or_default()) + "\n";
                if text.len() as u64 > reach::read::MAX_FILE {
                    return stop(1, "scan_too_large", "This scan is larger than 16 MB, so it wasn’t saved.");
                }
                write_new(p, text.as_bytes())?;
            }
            if a.json { say_json(&s)? } else { say(&terminal::summary(&s, &st, &again, a.save.as_deref().map(|p| quoted(p, "FILE")).as_deref()))? }
            Ok(part(&s))
        }
        "explain" => {
            let s = match &a.from {
                Some(f) => saved(f)?,
                None => fresh(workspace(a.workspace.as_ref())?)?,
            };
            let id = a.id.as_deref().unwrap_or_default();
            let Some(item) = terminal::find(&s, id) else { return stop(1, "finding_not_in_scan", "This scan doesn’t contain that finding.") };
            if a.json {
                let w = words::item(&s, &item);
                say_json(&json!({"schema": "worldline.reach.explain.v1", "id": item.id(), "title": w.title, "place": w.place, "found": w.found, "matters": w.matters, "change": w.change, "limit": w.limit}))?;
            } else {
                // The scan covered a folder this command wasn't given: leave its place open.
                let again = if again.is_empty() && s.header.workspace_selected { " --workspace DIR" } else { &again };
                say(&terminal::explain(&s, &item, &st, again))?;
            }
            Ok(part(&s))
        }
        "sends" => {
            let s = match &a.from {
                Some(f) => saved(f)?,
                None => fresh(workspace(a.workspace.as_ref())?)?,
            };
            if a.json {
                let missing = sends::not_covered(&s);
                say_json(&json!({"schema": "worldline.reach.sends.v1", "sends": s.derived.sends, "not_covered": missing, "limits": words::SENDS_LIMITS}))?;
            } else {
                say(&terminal::sends(&s, &st))?;
            }
            Ok(if s.derived.sends.iter().any(|x| x.state == Sending::Unknown) { 3 } else { 0 })
        }
        "check" => {
            check_free(a.out.as_ref())?;
            let here = ".".to_string();
            let folder = |given: &String| workspace(Some(given)).map(Option::unwrap_or_default);
            let (now, base) = (folder(a.workspace.as_ref().unwrap_or(&here))?, a.base.as_ref().map(folder).transpose()?);
            // Name files from where the command runs, as Git and GitHub do.
            let shown_in = folder(&here).ok().and_then(|h| now.strip_prefix(h).ok().map(Path::to_path_buf)).unwrap_or_default();
            let c = check::check(&now, base.as_deref(), &shown_in);
            let text = if a.json {
                json_text(&c)?
            } else if a.sarif {
                json_text(&sarif::sarif(&c))?
            } else if a.github {
                check::github(&c)
            } else if a.markdown {
                check::markdown(&c)
            } else {
                terminal::check(&c, &st)
            };
            match &a.out {
                Some(p) => write_new(p, text.as_bytes())?,
                None => say(&text)?,
            }
            Ok(c.exit())
        }
        "diff" => {
            let ws = workspace(a.workspace.as_ref())?;
            let before = saved(a.base.as_deref().unwrap_or_default())?;
            let after = match &a.from {
                Some(f) => saved(f)?,
                None => fresh(ws)?,
            };
            let c = compared(&before, &after)?;
            if a.json { say_json(&c)? } else { say(&terminal::comparison(&before, &after, &c, &st))? }
            Ok(if c.complete() { 0 } else { 3 })
        }
        "report" => {
            check_free(a.out.as_ref())?;
            let after = saved(a.from.as_deref().unwrap_or_default())?;
            let before = a.base.as_deref().map(saved).transpose()?;
            let c = before.as_ref().map(|b| compared(b, &after)).transpose()?;
            let html = report::html(&after, before.as_ref().zip(c.as_ref()));
            let out = a.out.as_deref().unwrap_or_default();
            write_new(out, html.as_bytes())?;
            say(&format!("Report saved to {}. Open it in your browser.\nPrivate report. It can include tool names and internal hosts.\n", words::plain_path(out)))?;
            Ok(if c.is_some_and(|c| !c.complete()) { 3 } else { part(&after) })
        }
        _ => {
            check_free(a.out.as_ref())?;
            let after = saved(a.from.as_deref().unwrap_or_default())?;
            let before = a.base.as_deref().map(saved).transpose()?;
            let c = before.as_ref().map(|b| compared(b, &after)).transpose()?;
            let Some(s) = share::project(&after, c.as_ref()) else {
                return stop(3, "scan_incomplete", "Nothing to share yet: some checks didn’t finish, so the counts could mislead. Run reach to see which.");
            };
            if a.json {
                return say_json(&s).map(|()| 0);
            }
            say(&terminal::share(&s, &st))?;
            match &a.out {
                Some(p) => {
                    let image = card::png(&s).or_else(|_| stop(1, "image_failed", "The image couldn’t be drawn."))?;
                    write_new(p, &image)?;
                    say(&format!("\nImage saved to {}. It shows exactly the lines above.\n", words::plain_path(p)))?;
                }
                None => say("\nThis is all a share card shows. Add --out progress.png to save it as an image.\n")?,
            }
            say("In a small team, even counts can tell people something. Sharing is up to you.\n")?;
            Ok(0)
        }
    }
}

fn manifest() -> Vec<(Option<Family>, Scope, String, &'static str)> {
    let mut m: Vec<_> = sources::all().iter().map(|s| (Some(s.family), s.scope, scan::shown(s.scope, &s.rel.to_string_lossy()), "read")).collect();
    m.push((Some(Family::ClaudeCode), Scope::Workspace, "~/.claude.json, the entry for that folder only".into(), "read"));
    m.extend(sources::CREDENTIALS.iter().map(|(_, rel)| (None, Scope::User, format!("~/{rel}"), "metadata")));
    m.push((None, Scope::User, "~/.ssh/id_*, *.pem, *.key (not *.pub)".into(), "metadata"));
    m.push((None, Scope::Workspace, "<workspace>/.env, .env.* (not .example, .sample, .template, .dist)".into(), "metadata"));
    m.extend(sources::SYSTEM_PROGRAM_DIRS.iter().map(|d| (None, Scope::User, d.to_string(), "name")));
    m.extend(sources::PROGRAM_DIRS.iter().map(|d| (None, Scope::User, format!("~/{d}"), "name")));
    m
}

fn main() {
    let raw: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let as_json = raw.iter().any(|a| a == "--json");
    let exit = match parse(raw).and_then(|a| run(&a)) {
        Ok(code) => code,
        Err(s) => {
            let mut err = std::io::stderr().lock();
            if as_json {
                let _ = writeln!(err, "{}", json!({"error": {"code": s.code, "message": s.message}}));
            } else if !s.message.is_empty() {
                let _ = writeln!(err, "{}", s.message);
            }
            s.exit
        }
    };
    std::process::exit(exit);
}

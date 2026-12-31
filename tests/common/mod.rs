#![allow(dead_code)]
use reach::model::*;
use reach::scan::{scan, Options};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

pub const CANARY: &str = "canary-4f9a8b7c6d5e4f3a";

/// An empty, made-up home folder. Removed when the test ends.
pub struct Home(pub PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
static N: AtomicU32 = AtomicU32::new(0);

impl Home {
    pub fn new() -> Home {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let p = base.join(format!("reach-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();
        Home(p)
    }
    pub fn put(&self, rel: &str, text: &str) -> PathBuf {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        self.mode(rel, 0o600);
        p
    }
    pub fn mode(&self, rel: &str, mode: u32) {
        std::fs::set_permissions(self.0.join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
    }
    pub fn options(&self) -> Options {
        Options { home: self.0.clone(), workspace: None, folder_only: false, managed_root: self.0.join("managed"), program_dirs: vec![self.0.join("bin")], moved: vec![], now: "2026-01-02T03:04:05Z".into() }
    }
    pub fn scan(&self) -> Snapshot {
        scan(&self.options())
    }
    pub fn scan_in(&self, ws: &Path) -> Snapshot {
        scan(&Options { workspace: Some(ws.to_path_buf()), ..self.options() })
    }
    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_reach"));
        c.args(args).env_clear().env("HOME", &self.0).current_dir(&self.0);
        c
    }
    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
    /// Runs and expects this exit code. Returns what was printed.
    pub fn ok(&self, exit: i32, args: &[&str]) -> String {
        let o = self.run(args);
        let (out, err) = (String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap());
        assert_eq!(o.status.code(), Some(exit), "{args:?}\n{out}\n{err}");
        out + &err
    }
    /// Every path under the home with its size and time, to show nothing changed.
    pub fn listing(&self) -> Vec<(PathBuf, u64, i64)> {
        let mut out = vec![];
        let mut todo = vec![self.0.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).unwrap().flatten() {
                let m = std::fs::symlink_metadata(e.path()).unwrap();
                out.push((e.path(), m.len(), m.mtime_nsec()));
                if m.is_dir() {
                    todo.push(e.path());
                }
            }
        }
        out.sort();
        out
    }
}

pub fn rules(s: &Snapshot) -> Vec<String> {
    let mut v: Vec<String> = s.derived.findings.iter().map(|f| f.rule.id()).collect();
    v.sort();
    v
}
pub fn server<'a>(s: &'a Snapshot, label: &str) -> &'a Server {
    s.servers.iter().find(|x| x.label.as_deref() == Some(label)).unwrap_or_else(|| panic!("no {label}"))
}
pub fn status(s: &Snapshot, source: &str) -> (Status, Option<Reason>) {
    s.coverage.iter().find(|c| c.source == source).map(|c| (c.status, c.reason)).unwrap()
}
pub fn servers(list: &str) -> String {
    format!("{{\"mcpServers\":{{{list}}}}}")
}

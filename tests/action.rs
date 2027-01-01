//! The GitHub Action, run against made-up repositories on this computer.
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::process::Command;

const LOOSE: &str = r#""issues":{"command":"npx","args":["-y","@acme/issues"]}"#;
const PINNED: &str = r#""issues":{"command":"npx","args":["-y","@acme/issues@1.2.3"]}"#;

struct Repo {
    h: Home,
}
struct Ran {
    code: Option<i32>,
    out: String,
    summary: String,
}

impl Repo {
    fn new() -> Repo {
        let r = Repo { h: Home::new() };
        std::fs::create_dir_all(r.h.0.join("server/acme/project")).unwrap();
        std::fs::create_dir_all(r.h.0.join("temp")).unwrap();
        r.git(&["init", "-q", "-b", "main"]);
        r.git(&["config", "uploadpack.allowFilter", "true"]);
        r.git(&["config", "uploadpack.allowAnySHA1InWant", "true"]);
        r.commit("README.md", "Hello\n");
        r
    }
    fn dir(&self) -> PathBuf {
        self.h.0.join("server/acme/project")
    }
    fn git(&self, args: &[&str]) -> String {
        let o = Command::new("git").args(args).current_dir(self.dir()).env("HOME", &self.h.0).env("GIT_CONFIG_NOSYSTEM", "1")
            .envs([("GIT_AUTHOR_NAME", "a"), ("GIT_AUTHOR_EMAIL", "a@example.test"), ("GIT_COMMITTER_NAME", "a"), ("GIT_COMMITTER_EMAIL", "a@example.test")]).output().unwrap();
        assert!(o.status.success(), "{args:?} {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap().trim().into()
    }
    fn commit(&self, file: &str, text: &str) -> String {
        self.h.put(&format!("server/acme/project/{file}"), text);
        self.saved()
    }
    fn saved(&self) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "x"]);
        self.git(&["rev-parse", "HEAD"])
    }
    /// Merges `change` into main, as GitHub does for a pull request, and runs the action there.
    fn pull_request(&self, event_base: &str, more: &[(&str, &str)]) -> Ran {
        self.git(&["checkout", "-q", "--detach", "main"]);
        self.git(&["merge", "-q", "--no-ff", "-m", "merge", "change"]);
        self.action(event_base, more)
    }
    /// The same for a change made on top of main, in an empty folder: Git can't
    /// switch between two names that a disk takes for one.
    fn pull_request_checked_out_new(&self, event_base: &str, more: &[(&str, &str)]) -> Ran {
        let merged = self.git(&["commit-tree", "change^{tree}", "-p", "main", "-p", "change", "-m", "merge"]);
        for e in std::fs::read_dir(self.dir()).unwrap().map(Result::unwrap).filter(|e| e.file_name() != ".git") {
            if e.file_type().unwrap().is_dir() { std::fs::remove_dir_all(e.path()).unwrap() } else { std::fs::remove_file(e.path()).unwrap() }
        }
        self.git(&["update-ref", "--no-deref", "HEAD", &merged]);
        self.git(&["reset", "-q", "--hard"]);
        self.action(event_base, more)
    }
    fn action(&self, event_base: &str, more: &[(&str, &str)]) -> Ran {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let summary = self.h.0.join("summary.md");
        let _ = std::fs::remove_file(&summary);
        let mut c = Command::new("bash");
        c.arg(root.join("action/run.sh")).env_clear().current_dir(&self.h.0).envs([
            ("PATH", std::env::var("PATH").unwrap().as_str()),
            ("GITHUB_ACTION_PATH", root.to_str().unwrap()),
            ("GITHUB_WORKSPACE", self.dir().to_str().unwrap()),
            ("GITHUB_SERVER_URL", &format!("file://{}/server", self.h.0.display())),
            ("GITHUB_REPOSITORY", "acme/project"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_SHA", &self.git(&["rev-parse", "HEAD"])),
            ("GITHUB_STEP_SUMMARY", summary.to_str().unwrap()),
            ("RUNNER_TEMP", self.h.0.join("temp").to_str().unwrap()),
            ("REACH_PROGRAM", env!("CARGO_BIN_EXE_reach")),
            ("REACH_BASE", event_base),
            ("REACH_TOKEN", "made-up"),
        ]);
        c.envs(more.iter().copied());
        let o = c.output().unwrap();
        assert_eq!(std::fs::read_dir(self.h.0.join("temp")).unwrap().count(), 0, "the work folder is left behind");
        Ran {
            code: o.status.code(),
            out: String::from_utf8(o.stdout).unwrap() + &String::from_utf8(o.stderr).unwrap(),
            summary: std::fs::read_to_string(summary).unwrap_or_default(),
        }
    }
}

#[test]
fn a_new_problem_fails_the_pull_request_and_an_old_one_does_not() {
    let r = Repo::new();
    let base = r.commit(".mcp.json", &servers(PINNED));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit(".mcp.json", &servers(LOOSE));
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=.mcp.json,line=1,title=A tool can change version by itself."), "{}", ran.out);
    assert!(ran.summary.contains("Reach found 1 thing to look at"), "{}", ran.summary);
    let ran = r.pull_request(&base, &[("REACH_FAIL", "false")]);
    assert_eq!(ran.code, Some(0));
    assert!(ran.out.contains("::warning file=.mcp.json") && !ran.out.contains("::error"), "{}", ran.out);

    // The same tool was already loose on main. The change only touches the readme.
    let r = Repo::new();
    let base = r.commit(".mcp.json", &servers(LOOSE));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    assert!(ran.out.contains("Reach flagged nothing in this change."), "{}", ran.out);
    assert!(ran.summary.contains("already there before this change"));
}

#[test]
fn a_folder_with_any_name_is_compared() {
    for folder in ["packages/my\"app", "a\\b", "tab\there", "new\nline", "packages/é app", "end\t", "--help", "-x", "a=b", "./--base"] {
        let r = Repo::new();
        let file = format!("{folder}/.mcp.json");
        let base = r.commit(&file, &servers(LOOSE));
        r.git(&["checkout", "-q", "-b", "change"]);
        r.commit("README.md", "Hello again\n");
        let ran = r.pull_request(&base, &[("REACH_PATH", folder)]);
        assert_eq!(ran.code, Some(0), "{folder:?} {}", ran.out);
        assert!(ran.summary.contains("already there before this change"), "{folder:?} {}", ran.summary);
        r.git(&["checkout", "-q", "change"]);
        r.commit(&file, &servers(&LOOSE.replace("@acme", "@other")));
        let ran = r.pull_request(&base, &[("REACH_PATH", folder)]);
        assert_eq!(ran.code, Some(1), "{folder:?} {}", ran.out);
    }
}

#[test]
fn two_folder_names_are_never_taken_for_one() {
    let r = Repo::new();
    r.h.put("server/acme/project/a\nb/README.md", "");
    let base = r.commit("a\u{1}b/.mcp.json", &servers(LOOSE));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("a\nb/.mcp.json", &servers(LOOSE));
    let ran = r.pull_request(&base, &[("REACH_PATH", "a\nb")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=a%0Ab/.mcp.json"), "{}", ran.out);
    for path in ["a\u{1}b", "a\u{2}b"] {
        let ran = r.pull_request(&base, &[("REACH_PATH", path)]);
        assert!(ran.code == Some(1) && ran.out.contains("control character"), "{path:?} {}", ran.out);
    }
}

#[test]
fn work_merged_by_others_is_not_blamed_on_this_change() {
    let r = Repo::new();
    let stale = r.git(&["rev-parse", "HEAD"]);
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    r.git(&["checkout", "-q", "main"]);
    r.commit(".mcp.json", &servers(LOOSE));
    // The event still names the commit from before main moved.
    let ran = r.pull_request(&stale, &[]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
}

#[test]
fn a_folder_and_a_link_are_compared_as_they_are() {
    let r = Repo::new();
    r.h.put("server/acme/project/apps/web/real.json", &servers(LOOSE));
    std::os::unix::fs::symlink("real.json", r.dir().join("apps/web/.mcp.json")).unwrap();
    let base = r.saved();
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    let ran = r.pull_request(&base, &[("REACH_PATH", "./apps/web/")]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    assert!(ran.out.contains("::warning file=apps/web/.mcp.json"), "{}", ran.out);
    r.git(&["checkout", "-q", "change"]);
    r.commit("apps/web/.cursor/mcp.json", &servers(LOOSE));
    let ran = r.pull_request(&base, &[("REACH_PATH", "apps/web")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=apps/web/.cursor/mcp.json"), "{}", ran.out);
    // A folder this change creates has no older version. Everything in it is new.
    r.git(&["checkout", "-q", "change"]);
    r.commit("fresh/.mcp.json", &servers(LOOSE));
    assert_eq!(r.pull_request(&base, &[("REACH_PATH", "fresh")]).code, Some(1));
}

#[test]
fn odd_paths_and_links_do_not_stop_it() {
    let r = Repo::new();
    r.h.put("server/acme/project/apps/web/.mcp.json", &servers(LOOSE));
    std::os::unix::fs::symlink("-odd", r.dir().join("apps/web/.cursor")).unwrap();
    std::os::unix::fs::symlink("apps", r.dir().join("linked")).unwrap();
    let base = r.saved();
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    for path in ["apps//web", "apps/./web", "apps/web//", "./apps/web/."] {
        let ran = r.pull_request(&base, &[("REACH_PATH", path)]);
        assert_eq!(ran.code, Some(0), "{path}: {}", ran.out);
        assert!(ran.summary.contains("1 finding was already there"), "{path}: {}", ran.summary);
    }
    // A folder that was a link before.
    r.git(&["checkout", "-q", "change"]);
    std::fs::remove_file(r.dir().join("linked")).unwrap();
    r.commit("linked/web/.mcp.json", &servers(LOOSE));
    let ran = r.pull_request(&base, &[("REACH_PATH", "linked/web")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=linked/web/.mcp.json"), "{}", ran.out);
    // The same, for a link that leads somewhere even in the older version.
    let r2 = Repo::new();
    std::os::unix::fs::symlink(".", r2.dir().join("linked")).unwrap();
    let base2 = r2.saved();
    r2.git(&["checkout", "-q", "-b", "change"]);
    std::fs::remove_file(r2.dir().join("linked")).unwrap();
    r2.commit("linked/.mcp.json", &servers(PINNED));
    let ran = r2.pull_request(&base2, &[("REACH_PATH", "linked")]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    r2.git(&["checkout", "-q", "change"]);
    r2.commit("linked/.mcp.json", &servers(LOOSE));
    let ran = r2.pull_request(&base2, &[("REACH_PATH", "linked")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=linked/.mcp.json"), "{}", ran.out);
    // The change removes the folder.
    r.git(&["checkout", "-q", "change"]);
    std::fs::remove_dir_all(r.dir().join("apps")).unwrap();
    r.saved();
    let ran = r.pull_request(&base, &[("REACH_PATH", "apps/web")]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    assert!(ran.out.contains("This change removes apps/web"), "{}", ran.out);
}

#[test]
fn a_submodule_in_place_of_the_settings_is_not_clean() {
    let r = Repo::new();
    let base = r.git(&["rev-parse", "HEAD"]);
    r.git(&["checkout", "-q", "-b", "change"]);
    r.git(&["update-index", "--add", "--cacheinfo", &format!("160000,{base},.claude")]);
    r.git(&["commit", "-q", "-m", "x"]);
    std::fs::create_dir(r.dir().join(".claude")).unwrap();
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("::error file=.claude,") && ran.out.contains("submodule"), "{}", ran.out);
    assert!(ran.summary.contains("couldn’t be checked at all"));
}

#[test]
fn a_name_in_other_capitals_is_checked_or_named() {
    let r = Repo::new();
    let base = r.commit(".MCP.json", &servers(LOOSE));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(0), "it was there before: {}", ran.out);
    r.git(&["checkout", "-q", "change"]);
    r.commit(".Cursor/mcp.json", &servers(LOOSE));
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    // A disk that ignores capitals opens it. Any other can't, and says so.
    let read = r.dir().join(".cursor/mcp.json").exists();
    assert_eq!(ran.out.contains("only in capitals"), !read, "{}", ran.out);

    // Both names are in the commit. Written to Git directly, since a disk that
    // ignores capitals can't hold the two.
    for (other, settings) in [(".MCP.json", ".mcp.json"), (".Cursor/mcp.json", ".cursor/mcp.json")] {
        let r = Repo::new();
        let base = r.commit(settings, &servers(PINNED));
        r.git(&["checkout", "-q", "-b", "change"]);
        r.h.put("server/loose.json", &servers(LOOSE));
        let blob = r.git(&["hash-object", "-w", "../../loose.json"]);
        r.git(&["-c", "core.ignoreCase=false", "update-index", "--add", "--cacheinfo", &format!("100644,{blob},{other}")]);
        r.git(&["commit", "-q", "-m", "x"]);
        r.git(&["reset", "-q", "--hard"]);
        let ran = r.action(&base, &[]);
        assert_eq!(ran.code, Some(1), "{other}: {}", ran.out);
        assert!(ran.out.contains(&format!("::error file={other},")) && ran.out.contains("only in capitals"), "{other}: {}", ran.out);
        assert!(ran.summary.contains("couldn’t be checked at all"));
    }
    // A link in other capitals.
    let r = Repo::new();
    let base = r.commit("real.json", &servers(LOOSE));
    r.git(&["checkout", "-q", "-b", "change"]);
    std::os::unix::fs::symlink("real.json", r.dir().join(".MCP.json")).unwrap();
    r.saved();
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
}

#[test]
fn a_folder_renamed_only_in_capitals_is_not_gone() {
    for (old, new) in [("apps/client", "apps/Client"), ("apps/été", "apps/ÉTÉ"), ("Код/β", "код/Β")] {
        let r = Repo::new();
        let base = r.commit(&format!("{old}/.mcp.json"), &servers(PINNED));
        r.git(&["checkout", "-q", "-b", "change"]);
        // In two steps, since a disk that ignores capitals has only one of them.
        r.git(&["mv", old, "moving"]);
        r.saved();
        std::fs::create_dir_all(r.dir().join(new).parent().unwrap()).unwrap();
        r.git(&["mv", "moving", new]);
        r.commit(&format!("{new}/.mcp.json"), &servers(LOOSE));
        r.git(&["checkout", "-q", "--detach"]);
        let path = [("REACH_PATH", old)];
        let ran = r.pull_request_checked_out_new(&base, &path);
        assert_eq!(ran.code, Some(1), "{old}: {}", ran.out);
        // On a disk that ignores capitals, it's still the same folder.
        let same = r.dir().join(old).exists();
        let says = if same { "can change version".into() } else { format!("has {new}/.mcp.json") };
        assert!(ran.out.contains(&says), "{old}: {}", ran.out);
        // One that is really gone has nothing to check.
        r.git(&["mv", new, "other"]);
        let gone = r.saved();
        r.git(&["branch", "-f", "change", &gone]);
        let ran = r.pull_request_checked_out_new(&base, &path);
        assert!(ran.code == Some(0) && ran.out.contains(&format!("removes {old}")), "{old}: {}", ran.out);
    }
}

#[test]
fn a_checkout_in_a_subfolder_is_refused() {
    let r = Repo::new();
    let base = r.commit(".mcp.json", &servers(LOOSE));
    let above = r.h.0.join("server/acme");
    let ran = r.action(&base, &[("GITHUB_WORKSPACE", above.to_str().unwrap()), ("REACH_PATH", "project")]);
    assert_eq!(ran.code, Some(1));
    assert!(ran.out.contains("at the top of the workspace"), "{}", ran.out);
}

#[test]
fn files_left_out_of_archives_are_still_compared() {
    let r = Repo::new();
    r.commit(".gitattributes", ".mcp.json export-ignore\n");
    let base = r.commit(".mcp.json", &servers(LOOSE));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit("README.md", "Hello again\n");
    let ran = r.pull_request(&base, &[]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
}

#[test]
fn without_a_pull_request_the_whole_project_is_checked() {
    let r = Repo::new();
    r.commit(".mcp.json", &servers(LOOSE));
    let ran = r.action("", &[("GITHUB_EVENT_NAME", "push")]);
    assert_eq!(ran.code, Some(1));
    assert!(ran.out.contains("Reach found 1 thing to look at in this project’s agent settings."), "{}", ran.out);
}

#[test]
fn unusable_settings_stop_with_a_reason() {
    let r = Repo::new();
    for (set, said) in [
        (("REACH_PATH", "../other"), "inside the repository"),
        (("REACH_PATH", "/etc"), "inside the repository"),
        (("REACH_PATH", "missing"), "no folder called missing"),
        (("REACH_FAIL", "no"), "true or false"),
        (("GITHUB_EVENT_NAME", "pull_request_target"), "Run this on pull_request"),
        (("REACH_BASE", "0123456789012345678901234567890123456789"), "couldn’t be read"),
    ] {
        let ran = r.action("", &[set]);
        assert_eq!(ran.code, Some(1), "{set:?}");
        assert!(ran.out.contains(said), "{set:?}: {}", ran.out);
    }
}

/// `curl` is replaced, so nothing is downloaded.
#[test]
fn a_download_runs_only_when_it_matches() {
    let r = Repo::new();
    let mac = cfg!(target_os = "macos");
    let arch = if std::env::consts::ARCH == "aarch64" { "arm64" } else { std::env::consts::ARCH };
    if mac && arch != "arm64" {
        return;
    }
    let name = format!("reach-9.9.9-{}-{arch}", if mac { "macos" } else { "linux" });
    let file = format!("{name}.{}", if mac { "zip" } else { "tar.gz" });
    std::fs::create_dir_all(r.h.0.join(&name)).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_reach"), r.h.0.join(&name).join("reach")).unwrap();
    let pack = if mac { format!("zip -qr {file} {name}") } else { format!("tar -czf {file} {name}") };
    assert!(Command::new("sh").args(["-c", &pack]).current_dir(&r.h.0).status().unwrap().success());
    let sum = Command::new("sh").args(["-c", &format!("shasum -a 256 {file}")]).current_dir(&r.h.0).output().unwrap();
    let sum = String::from_utf8(sum.stdout).unwrap();
    // Takes the file named by -o, and records the address.
    r.h.put("tools/curl", &format!("#!/bin/sh\nfor a; do last=$a; [ \"$p\" = -o ] && out=$a; p=$a; done\necho \"$last\" > '{0}/asked'\ncp '{0}/{file}' \"$out\"\n", r.h.0.display()));
    r.h.mode("tools/curl", 0o755);
    let path = format!("{}:{}", r.h.0.join("tools").display(), std::env::var("PATH").unwrap());
    let run = |list: &str| {
        r.h.put("copy/action/release.txt", list);
        r.action("", &[("PATH", &path), ("REACH_PROGRAM", ""), ("GITHUB_ACTION_PATH", r.h.0.join("copy").to_str().unwrap())])
    };
    let ran = run("# not released\n");
    assert!(ran.code == Some(1) && ran.out.contains("no release yet"), "{}", ran.out);
    assert!(!r.h.0.join("asked").exists());
    let ran = run(&format!("version 9.9.9\n{sum}"));
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    assert_eq!(std::fs::read_to_string(r.h.0.join("asked")).unwrap().trim(), format!("https://github.com/ChaosChain/reach/releases/download/v9.9.9/{file}"));
    let ran = run(&format!("version 9.9.9\n{}  {file}\n", "0".repeat(64)));
    assert!(ran.code == Some(1) && ran.out.contains("wasn’t run"), "{}", ran.out);
    let ran = run("version 9.9.9\nabc  another.zip\n");
    assert!(ran.code == Some(1) && ran.out.contains(&format!("has no {file}")), "{}", ran.out);
}

#[test]
fn sarif_input_writes_valid_sarif_and_refuses_unsafe_paths() {
    let r = Repo::new();
    let base = r.commit(".mcp.json", &servers(PINNED));
    r.git(&["checkout", "-q", "-b", "change"]);
    r.commit(".mcp.json", &servers(LOOSE));

    let ran = r.pull_request(&base, &[("REACH_SARIF", "reach.sarif")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(r.dir().join("reach.sarif")).unwrap()).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 1);
    assert_eq!(doc["runs"][0]["results"][0]["ruleId"], "mcp.unpinned");
    assert_eq!(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".mcp.json");
    assert_eq!(doc["runs"][0]["invocations"][0]["executionSuccessful"], true);

    // Refuses overwriting an existing file.
    let ran = r.pull_request(&base, &[("REACH_SARIF", "reach.sarif")]);
    assert_eq!(ran.code, Some(1), "{}", ran.out);
    assert!(ran.out.contains("already exists"), "{}", ran.out);

    // REACH_FAIL=false still writes SARIF and exits 0.
    let ran = r.pull_request(&base, &[("REACH_FAIL", "false"), ("REACH_SARIF", "report.sarif")]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(r.dir().join("report.sarif")).unwrap()).unwrap();
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 1);

    // Refuses paths outside the repository and .git metadata.
    for bad in ["../escape.sarif", "/tmp/escape.sarif", "dir/", ".", ".git/out.sarif"] {
        let ran = r.pull_request(&base, &[("REACH_SARIF", bad)]);
        assert_eq!(ran.code, Some(1), "{bad}: {}", ran.out);
    }

    // Removing the watched folder still writes a valid empty SARIF file.
    let r2 = Repo::new();
    let base2 = r2.commit("apps/web/.mcp.json", &servers(LOOSE));
    r2.git(&["checkout", "-q", "-b", "change"]);
    std::fs::remove_dir_all(r2.dir().join("apps")).unwrap();
    r2.saved();
    let ran = r2.pull_request(&base2, &[("REACH_PATH", "apps/web"), ("REACH_SARIF", "removed.sarif")]);
    assert_eq!(ran.code, Some(0), "{}", ran.out);
    let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(r2.dir().join("removed.sarif")).unwrap()).unwrap();
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    assert_eq!(doc["runs"][0]["invocations"][0]["executionSuccessful"], true);
}

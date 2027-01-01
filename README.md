# Worldline Reach

**Your AI agents’ tools can hold your keys and change version by themselves. See which ones, in one command.**

[![Tests](https://github.com/ChaosChain/reach/actions/workflows/test.yml/badge.svg)](https://github.com/ChaosChain/reach/actions/workflows/test.yml) [![Release](https://img.shields.io/github/v/release/ChaosChain/reach?color=black)](https://github.com/ChaosChain/reach/releases/latest) [![Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-black)](LICENSE)

![Reach finds three problems, the settings are edited, and the next scan says: Three findings cleared. None remain.](assets/demo.gif)

Reach reads the settings of Claude Code, Codex, Cursor, VS Code, Gemini CLI, Claude Desktop, Cline, Windsurf, OpenCode and Zed. It tells you what to look at first. Make the change, scan again, and see what cleared.

- **It never starts your tools.** Some scanners launch each tool and connect to it. Reach only reads the settings files.
- **Nothing leaves your computer.** There is no network code, no account and no tracking.
- **It keeps secrets out of its results.** It leaves out every value it recognises as a secret.
- **It changes nothing.** You make the edits. Reach shows whether they worked.

## Get it

**Mac with Apple silicon**, using [Homebrew](https://brew.sh):

```sh
brew install chaoschain/reach/worldline-reach
reach
```

**Without Homebrew:** download the zip from [Releases](https://github.com/ChaosChain/reach/releases/latest), unzip it, and run it from Terminal. It’s the same program, signed and notarized, and each release lists a SHA-256 checksum.

```sh
cd ~/Downloads/reach-0.3.0-macos-arm64
./reach
```

**Linux**, x86-64. It needs nothing installed:

```sh
curl -LO https://github.com/ChaosChain/reach/releases/download/v0.3.0/reach-0.3.0-linux-x86_64.tar.gz
tar -xzf reach-0.3.0-linux-x86_64.tar.gz
./reach-0.3.0-linux-x86_64/reach
```

On Arm, use `arm64` in place of `x86_64`. The SHA-256 checksums are on the [release page](https://github.com/ChaosChain/reach/releases/latest).

**Any Mac or Linux computer with [Rust](https://rustup.rs):**

```sh
cargo install --locked --git https://github.com/ChaosChain/reach
reach
```

Reach is tested with Rust 1.97.1 on macOS and Linux.

## What you see

```text
$ reach
Worldline Reach   Local configuration scan

2 agent configurations · 2 MCP entries · 3 findings

Review first
  The Issues tool could run a different version with your secret.
  Claude Code · ~/.claude.json

  The package has no fixed version, and its settings include a secret
  (ISSUES_TOKEN). A new release would get that secret the next time the tool
  starts.
  Choose a version you trust, and move the secret out of the file.

  reach explain G-60d5a95a
```

## Check every pull request

Settings for AI agents get committed too, in files such as `.mcp.json`. Add this file to your repository, and Reach checks each change to them before it’s merged:

```yaml
# .github/workflows/reach.yml
name: Reach
on: pull_request
permissions:
  contents: read
jobs:
  reach:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: ChaosChain/reach@v0.3.0
```

It fails when a change adds or edits something Reach flags, such as a tool with no exact version or a secret in the file. The message appears on the file, with what to change. Entries the change doesn’t touch are counted and don’t fail the check. It also fails when the change adds something Reach can’t check, such as a link in place of a settings file.

| Option | Default | What it does |
|---|---|---|
| `path` | `.` | The folder that holds the agent settings |
| `fail` | `true` | Use `false` to report without failing |
| `sarif` | `""` | Write SARIF 2.1.0 output to a new file inside the repository, for GitHub Code Scanning |

- **It needs read access only**, so it also works for pull requests from forks.
- **Reach still has no network code.** The action downloads Reach from this repository’s releases, checks its SHA-256, and reads the older version of the settings files with Git. Nothing is sent to us.
- **Check out the whole repository at the top of the workspace**, as above. If you check out another commit, the change is compared with the tip of the target branch.
- **It checks one folder.** Settings in another, such as `packages/app/.mcp.json`, need their own step with `path: packages/app`.
- **A pull request can edit its own workflow.** To rely on the check, make it required, and ask for a review of changes to `.github/workflows`.

Before you push, run the same comparison yourself. This one compares your folder with `main`:

```sh
git worktree add ../base main
reach check --base ../base
```

Without `--base`, `reach check` reports everything it finds in the folder, not only what you changed.

To upload findings to GitHub’s Security tab (Code Scanning), add `security-events: write` and pass `sarif`:

```yaml
      - uses: ChaosChain/reach@v0.3.0
        with:
          sarif: reach.sarif
      - if: always() && hashFiles('reach.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reach.sarif
```

Or generate SARIF 2.1.0 locally:

```sh
reach check --sarif --out reach.sarif
```

## Use it

```sh
reach                                                   # scan your own settings
reach --workspace .                                     # include this folder’s agent settings
reach check                                             # only the settings kept in this project
reach explain G-60d5a95a                                # one finding: why, and what to change
reach --save before.json                                # save a private scan before you edit
reach diff --base before.json                           # what changed since
reach --save after.json                                 # save another after you edit
reach sends                                             # what your agents send home
reach report --from before.json --out before.html       # a private page to read
reach share --from after.json --base before.json --out progress.png   # counts only
reach scope                                             # everything Reach looks at
```

Reach never edits your settings. It never replaces a file, and new files can be read only by you.

| Exit code | Meaning |
|---|---|
| 0 | Done, with or without findings |
| 1 | Failed, or the finding isn’t in this scan |
| 2 | Wrong use, or a file Reach can’t use |
| 3 | Done in part: something couldn’t be read or compared |
| 4 | `reach check` found something, or found something new with `--base` |

## What it checks

Claude Code, Codex, Cursor, VS Code, Gemini CLI, Claude Desktop, Cline, Windsurf, OpenCode and Zed. [Every file it looks at](docs/what-reach-reads.md).

| Rule | What it means |
|---|---|
| `mcp.unpinned` | A tool from npm, PyPI or Docker with no exact version |
| `mcp.inline_secret` | A secret written in a tool’s settings |
| `mcp.http` | A remote tool reached without encryption |
| `claude.bypass` | Claude Code set to skip permission prompts |
| `claude.shell` | A broad Bash allow rule in Claude Code settings |
| `claude.auto_mcp` | A project’s own tools start without asking |
| `claude.hooks_disabled` | Claude Code’s hooks turned off |
| `codex.full_access` | Codex running outside its sandbox |
| `codex.no_approval` | Codex set to never ask |
| `credential.broad_mode` | Group or other read bits set on a file that usually holds keys |

## What your agents send home

Coding agents can send usage data and error reports to the company that makes them. `reach sends` shows what your settings say about that, and what to write to turn it off.

| Agent | What it covers | Setting |
|---|---|---|
| Claude Code | Usage data | `DISABLE_TELEMETRY`, `DO_NOT_TRACK` |
| Claude Code | Error reports | `DISABLE_ERROR_REPORTING` |
| Claude Code | Both of these | `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` |
| Codex | Usage data | `analytics.enabled` |
| Gemini CLI | Usage data | `privacy.usageStatisticsEnabled` |
| VS Code | Usage data, crash and error reports | `telemetry.telemetryLevel` |

These aren’t findings, and they don’t change the counts. Reach reads the settings files. It doesn’t watch your network, so it can’t see what is really sent, or anything an agent sends without a setting for it. Feedback, surveys and other requests have their own settings, which Reach doesn’t check. Your prompts, and what an agent reads to answer them, still go to the company that runs its model. Cursor, Claude Desktop, Cline, Windsurf, OpenCode and Zed aren’t covered yet.

## What it can’t tell you

- Whether something bad happened. Findings are about settings.
- What an agent really sends. Reach shows what its settings say.
- Whether a package is safe. Reach doesn’t look packages up.
- Whether a secret works, or whether a value with an unusual name and shape is one. A secret used as the name of a tool, package or host can show up in your private scan.
- What a command-line option, a plugin or another settings file changes in a session.
- Whether an agent can open a key file. It tells you whether your account can.

A saved scan isn’t signed. Anyone who can edit the file can change it, so treat it as notes for yourself.

## Sharing

`reach share` makes a card with counts and nothing else: no names, paths, hosts or dates. Two people with the same counts get the same image, byte for byte. Reach refuses to make one when a check that could change the counts didn’t finish. The [saved scan](schemas/scan.v2.schema.json) and the report are private, because they include tool names and hosts.

## Watching and limiting agents while they run

Reach shows what your settings allow. [Worldline](https://getworldline.com) records what agents do and can stop them. Reach doesn’t need it.

## Help make it better

The most useful things to send are a settings file Reach misreads, with made-up names and keys, or [support for another agent](CONTRIBUTING.md). If Reach found something on your computer, a star helps other people find it.

Licence: Apache-2.0. The bundled Geist Mono font is under the [SIL Open Font License](assets/GeistMono-OFL.txt).

# Worldline Reach

**See what you gave your AI agents’ tools access to.**

Reach reads the settings of the AI agents on your computer and tells you what to look at first: a tool that can change version by itself while holding your token, a secret written in a settings file, an agent that never asks before it acts. Make the change, scan again, and see what cleared.

It runs on your computer. It uses no network and starts no program. It leaves out every value it recognises as a secret, so none is shown or saved.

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

## Get it

For Macs with Apple silicon, download the zip from [Releases](https://github.com/ChaosChain/reach/releases/latest), unzip it and run `./reach`. Each release lists a SHA-256 checksum.

On anything else, build it with Rust. Reach is built and tested with 1.97.1 on a Mac. It also compiles for Linux, where it hasn’t been tested yet.

```sh
cargo build --release --locked
./target/release/reach
```

## Use it

```sh
reach                                                   # scan your own settings
reach --workspace .                                     # include this folder’s agent settings
reach explain G-60d5a95a                                # one finding: why, and what to change
reach --save before.json                                # save a private scan before you edit
reach diff --base before.json                           # what changed since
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

## What it checks

Claude Code, Codex, Cursor, VS Code, Gemini CLI, Claude Desktop, Cline and Windsurf. [Every file it looks at](docs/what-reach-reads.md).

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

## What it can’t tell you

- Whether something bad happened. Findings are about settings.
- Whether a package is safe. Reach doesn’t look packages up.
- Whether a secret works, or whether a value with an unusual name and shape is one. A secret used as the name of a tool, package or host can show up in your private scan.
- What a command-line option, a plugin or another settings file changes in a session.
- Whether an agent can open a key file. It tells you whether your account can.

Take a fresh baseline if you saved scans with the earlier ruleset. Reach now records confidence on each row and checks the full list of sources before sharing or comparing scans.

A saved scan isn’t signed. Anyone who can edit the file can change it, so treat it as notes for yourself.

## Sharing

`reach share` makes a card with counts and nothing else: no names, paths, hosts or dates. Two people with the same counts get the same image, byte for byte. Reach refuses to make one when a check didn’t finish. The [saved scan](schemas/scan.v1.schema.json) and the report are private, because they include tool names and hosts.

## Watching and limiting agents while they run

Reach shows what your settings allow. [Worldline](https://getworldline.com) records what agents do and can stop them. Reach doesn’t need it.

Licence: Apache-2.0. The bundled Geist Mono font is under the [SIL Open Font License](assets/GeistMono-OFL.txt).

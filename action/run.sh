#!/usr/bin/env bash
# Runs `reach check` on a pull request. Reach itself has no network code: this
# script downloads the program, checks it against the SHA-256 kept beside this
# file, and reads the older version of the settings files with Git.
set -euo pipefail
umask 077

escape() {
  local s=${1//'%'/%25}
  s=${s//$'\r'/%0D}
  printf '%s' "${s//$'\n'/%0A}"
}
quit() {
  echo "::error title=Worldline Reach::$(escape "$1")"
  exit 1
}
[[ ${REACH_FAIL:-true} == true || $REACH_FAIL == false ]] || quit "“fail” can be true or false."
[[ ${GITHUB_EVENT_NAME:-} != pull_request_target ]] ||
  quit "Run this on pull_request. pull_request_target checks out the older version, so there would be nothing to compare."
cd "$GITHUB_WORKSPACE"
path=/${REACH_PATH:-.}/
while [[ $path == *//* ]]; do path=${path//\/\//\/}; done
while [[ $path == */./* ]]; do path=${path//\/.\//\/}; done
[[ ${REACH_PATH:-} != /* && $path != */../* ]] || quit "“path” must be a folder inside the repository."
path=${path#/}
path=${path%/}
[[ -n $path ]] || path=.
# These two stand for something else in the lists below.
[[ $path != *[$'\001\002']* ]] || quit "“path” has a control character that Reach can’t handle. Rename that folder."

sarif=${REACH_SARIF:-}
if [[ -n $sarif ]]; then
  sarif_norm=/${sarif}/
  while [[ $sarif_norm == *//* ]]; do sarif_norm=${sarif_norm//\/\//\/}; done
  while [[ $sarif_norm == */./* ]]; do sarif_norm=${sarif_norm//\/.\//\/}; done
  [[ $sarif != /* && $sarif_norm != */../* && $sarif != */ ]] || quit "“sarif” must be a file path inside the repository."
  sarif=${sarif_norm#/}
  sarif=${sarif%/}
  [[ -n $sarif && $sarif != . ]] || quit "“sarif” must be a file path inside the repository."
  [[ $sarif != *[$'\001\002']* ]] || quit "“sarif” has a control character that Reach can’t handle."
fi

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/reach.XXXXXX")
trap 'rm -rf "$work"' EXIT

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1; }

reach=${REACH_PROGRAM:-}
if [[ -z $reach ]]; then
  list=$GITHUB_ACTION_PATH/action/release.txt
  version=$(sed -n 's/^version \([0-9.]*\)$/\1/p' "$list")
  [[ -n $version ]] || quit "This copy of the action has no release yet. Use a released version, such as ChaosChain/reach@v0.3.0."
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=reach-$version-linux-x86_64 file=$name.tar.gz ;;
    Linux-aarch64 | Linux-arm64) name=reach-$version-linux-arm64 file=$name.tar.gz ;;
    Darwin-arm64) name=reach-$version-macos-arm64 file=$name.zip ;;
    *) quit "Reach has no program for this runner yet. Use a Linux runner, or a Mac with Apple silicon." ;;
  esac
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$list")
  [[ ${#want} == 64 ]] || quit "This version of the action has no $file."
  curl -fsSL --retry 3 --proto '=https' --proto-redir '=https' -o "$work/$file" "https://github.com/ChaosChain/reach/releases/download/v$version/$file" ||
    quit "Reach $version couldn’t be downloaded from GitHub."
  [[ $(sha256 "$work/$file") == "$want" ]] || quit "The download doesn’t match the SHA-256 kept in this action, so it wasn’t run."
  case $file in
    *.zip) unzip -q "$work/$file" -d "$work" ;;
    *) tar -xzf "$work/$file" -C "$work" ;;
  esac
  reach=$work/$name/reach
fi

# Git reads this file on top of the runner's own settings. It trusts the
# checkout, which another account may own in a container, and holds the token,
# so the token is never part of a command line.
mkdir "$work/home"
{
  if [[ -f ${HOME:-}/.gitconfig ]]; then printf '[include]\n\tpath = "%s"\n' "$HOME/.gitconfig"; fi
  printf '[safe]\n\tdirectory = *\n'
  if [[ -n ${REACH_TOKEN:-} && ${GITHUB_SERVER_URL:-} == https://* ]]; then
    printf '[http "%s/"]\n\textraheader = "AUTHORIZATION: basic %s"\n' "$GITHUB_SERVER_URL" "$(printf 'x-access-token:%s' "$REACH_TOKEN" | base64 | tr -d '\n')"
  fi
} >"$work/home/.gitconfig"
unset REACH_TOKEN
git() { HOME=$work/home GIT_TERMINAL_PROMPT=0 command git "$@"; }

# The lists below have one name on each line, so a line break inside a name is
# kept as this mark. The mark itself becomes another one, which no name Reach
# looks for has, so two different names never look the same.
mark=$'\001' break=$'\n'
listed() { LC_ALL=C tr '\n\000\001' '\001\n\002'; }

# Every settings file Reach reads in a project, from Reach's own list.
"$reach" scope --json | sed -n 's|^ *"location": "<workspace>/\([^ ,]*\)",*$|\1|p' | while IFS= read -r file; do
  if [[ $path == . ]]; then printf '%s\n' "$file"; else printf '%s\n' "${path//$break/$mark}/$file"; fi
done >"$work/wanted"
[[ -s $work/wanted ]] || quit "Reach didn’t list the files it reads."
# And the folders on the way to them.
LC_ALL=C awk '{ print; n = split($0, p, "/"); at = ""; for (i = 1; i < n; i++) { at = at p[i]; if (!(at in seen)) print at; seen[at]; at = at "/" } }' "$work/wanted" >"$work/known"

# Those files in one commit, in any mix of capitals, and any link or submodule
# on the way to them. One line each: mode, type, object, tab, path. Another list
# can be named.
in_commit() {
  LC_ALL=C awk '
    NR == FNR { file[tolower($0)]; n = split(tolower($0), p, "/"); at = ""; for (i = 1; i < n; i++) { at = at p[i]; folder[at]; at = at "/" } next }
    { name = tolower(substr($0, index($0, "\t") + 1)) }
    name in file && $1 !~ /^040000/ || name in folder && $1 ~ /^1[26]0000/
  ' "${1:-$work/wanted}" -
}

older=${REACH_BASE:-}
: >"$work/then"
: >"$work/now"
if git rev-parse --git-dir >/dev/null 2>&1; then
  if [[ -z $(git rev-parse --show-prefix) ]]; then git ls-tree -r -t -z HEAD | listed | in_commit >"$work/now"; fi
fi
compare=()
if [[ -n $older ]]; then
  prefix=$(git rev-parse --show-prefix 2>/dev/null) && [[ -z $prefix ]] ||
    quit "Check out the repository at the top of the workspace first, with actions/checkout and no “path”. Git must be installed."
  # The older version is the first parent of the merge commit GitHub checks out.
  # The commit named in the event can be older than that, and would show other
  # people's changes as this one's.
  if [[ $(git rev-parse HEAD) == "${GITHUB_SHA:-}" ]]; then
    parents=$(git cat-file commit HEAD | sed '/^$/q' | sed -n 's/^parent //p')
    if [[ $parents == *$'\n'* ]]; then older=${parents%%$'\n'*}; fi
  fi
  git init -q --bare "$work/history"
  g() { git -C "$work/history" "$@"; }
  g remote add origin "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
  # Commits and folder lists only. The few settings files are read below.
  g fetch -q --depth=1 --no-tags --filter=blob:none origin "$older" ||
    quit "The older version couldn’t be read. The job needs “contents: read”."
  g ls-tree -r -t -z "$older" | listed | in_commit >"$work/then"
  mkdir "$work/older"
  while IFS= read -r line; do
    read -r mode _ object <<<"${line%%$'\t'*}"
    name=${line#*$'\t'}
    name=${name//$mark/$break}
    to=$work/older/$name
    [[ $mode != 160000 ]] || continue
    mkdir -p "${to%/*}"
    # Kept as a link, which Reach reports and doesn't follow.
    if [[ $mode == 120000 ]]; then
      [[ -e $to || -L $to ]] || ln -s -- "$(g cat-file blob "$object")" "$to"
    else
      g cat-file blob "$object" >"$to"
    fi
  done <"$work/then"
  # A folder that was missing or reached through a link has no older version.
  old=$work/older
  left=$path/
  while [[ -n $left ]]; do
    old=$old/${left%%/*}
    left=${left#*/}
    [[ -d $old && ! -L $old ]] || { old=$work/none && mkdir "$old" && break; }
  done
  compare=(--base "$old")
fi

if [[ ! -d $path ]]; then
  if [[ -n $older && $(g cat-file -t "$older:$path" 2>/dev/null) == tree ]]; then
    # A folder renamed only in capitals is still the same one on a Mac. The
    # tools here know capitals only from A to Z, so any other letters count as
    # the same.
    if [[ ! -s $work/now ]]; then
      alike() { LC_ALL=C tr -s '\200-\377' '?'; }
      git ls-tree -r -t -z HEAD | listed >"$work/all"
      alike <"$work/all" >"$work/all-alike"
      alike <"$work/wanted" >"$work/wanted-alike"
      in_commit "$work/wanted-alike" <"$work/all-alike" >"$work/found"
      if IFS= read -r line <"$work/found"; then
        at=$(grep -nxF -m 1 -- "$line" "$work/all-alike")
        sed -n "${at%%:*}p" "$work/all" >"$work/now"
      fi
    fi
    if [[ -s $work/now ]]; then
      IFS= read -r line <"$work/now"
      name=${line#*$'\t'}
      quit "There is no folder called $path now, but this change has ${name//$mark/$break}. On a Mac, agents may read it. If the folder has a new name, change “path” to match."
    fi
    if [[ -n $sarif ]]; then
      mkdir -p "$work/empty"
      empty_dir=$(cd "$work/empty" && pwd -P)
      "$reach" check --workspace="$empty_dir" --sarif --out="$sarif" || quit "Reach couldn’t write the SARIF file."
    fi
    echo "This change removes $(escape "$path"), so there are no settings to check."
    exit 0
  fi
  quit "There is no folder called $path. Does the job check out the repository first?"
fi

# What Reach can't see here: submodules, and names that differ only in capitals.
# On a Mac those names are the real settings files; on Linux nothing opens them.
apart=0
: >"$work/apart"
cut -f 2- "$work/now" >"$work/names"
while IFS= read -r line; do
  entry=${line%%$'\t'*} name=${line#*$'\t'}
  if [[ $entry == 160000* ]]; then
    why="It’s a submodule, and Reach reads only this repository."
  elif grep -qxF -- "$name" "$work/known"; then
    continue
  else
    exact=$(grep -m 1 -ixF -- "$name" "$work/known")
    # On a disk that ignores capitals, Reach reads it by the usual name. If the
    # commit has a file by that name too, only one of them is on the disk.
    if [[ ${name//$mark/$break} -ef ${exact//$mark/$break} ]] && ! grep -qxF -- "$exact" "$work/names"; then continue; fi
    why="Its name differs from $exact only in capitals. On a Mac, agents may read it."
  fi
  level=warning
  if [[ -z $older ]] || ! grep -qxF -- "$line" "$work/then"; then level=error apart=1; fi
  at=$(escape "${name//$mark/$break}")
  why=${why//$mark/ }
  at=${at//:/%3A}
  echo "::$level file=${at//,/%2C},title=Reach couldn’t check this::$(escape "$why")" >>"$work/apart"
done <"$work/now"

code=0
"$reach" check --workspace="$path" ${compare[@]+"${compare[@]}"} --markdown >"$work/summary.md" || code=$?
[[ $code == 0 || $code == 3 || $code == 4 ]] || quit "Reach couldn’t check this folder. See the lines above."
if [[ -s $work/apart ]]; then
  printf '\nSome files couldn’t be checked at all. The messages on this run name them.\n' >>"$work/summary.md"
fi
[[ -z ${GITHUB_STEP_SUMMARY:-} ]] || cat "$work/summary.md" >>"$GITHUB_STEP_SUMMARY"
"$reach" check --workspace="$path" ${compare[@]+"${compare[@]}"} --github >"$work/messages" || true
if [[ -n $sarif ]]; then
  sarif_code=0
  "$reach" check --workspace="$path" ${compare[@]+"${compare[@]}"} --sarif --out="$sarif" || sarif_code=$?
  [[ $sarif_code == 0 || $sarif_code == 3 || $sarif_code == 4 ]] || quit "Reach couldn’t write the SARIF file."
fi
cat "$work/apart" "$work/messages" >"$work/all"
if [[ ${REACH_FAIL:-true} == false ]]; then
  sed 's/^::error /::warning /' "$work/all"
  exit 0
fi
cat "$work/all"
[[ $code == 0 && $apart == 0 ]] || exit 1

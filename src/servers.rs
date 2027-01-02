//! One configured MCP server: what it starts, whether that can change by
//! itself, and whether a secret is written in its settings. Values are looked
//! at here and dropped here. Only the names of settings leave this module.
//! Anything not understood is kept as unknown, never as clean.
use crate::model::{server_id, unnamed_server_id, Family, Pin, Runs, Scheme, Scope, Secret, Server};
use regex_lite::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::OnceLock;

macro_rules! re {
    ($f:ident, $p:expr) => {
        fn $f() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| Regex::new($p).expect("valid pattern"))
        }
    };
}
// Names that hold a secret whatever its shape, and names that often do.
re!(strong_name, r"(?i)(^|[_-])(TOKEN|SECRET|PASSWORD|PASSWD|PASS|PASSPHRASE|PWD|PAT|API[_-]?KEYS?|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|SECRET[_-]?KEY)($|[_-])");
re!(weak_name, r"(?i)(^|[_-])(KEY|CREDENTIALS?|AUTH|AUTHORIZATION|COOKIE|DSN)($|[_-])");
re!(
    not_secret_name,
    r"(?i)(PUBLIC|PUBLISHABLE)|^PWD$|(^|[_-])(MAX|MIN|MAXIMUM|MINIMUM|NUM)[_-]|(SORT|PRIMARY|PARTITION|FOREIGN|CACHE|HOT)[_-]KEY$|[_-](ID|URL|URI|FILE|PATH|DIR|TYPE|HOST|PORT|NAME|ENABLED|DISABLED|REQUIRED|TIMEOUT|TTL|LIMIT|HEADER|HEADERS|MODE|METHOD|ARN|PREFIX|SUFFIX|ENV|VAR|FORMAT|PROVIDER|SERVER|ENDPOINT|SCOPE|SCOPES|REGION|VERSION|ALGORITHM|ISSUER|AUDIENCE|STORE|SOCK|SOURCE|BUDGET|STRATEGY|BACKEND|COUNT|SIZE|LENGTH|EXPIRY|LIFETIME)$"
);
re!(
    secret_value,
    r"(?:^|[^A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abeprs]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{16,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{30,}|lin_api_[A-Za-z0-9]{20,}|ntn_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.)|[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@?#]*:[^\s@/?#]+@"
);
re!(with_default, r"\$\{[^}:]*:[-=]([^}]*)\}");
re!(braces, r"\$\{[^}]*\}|\{(?:env|file):[^}]*\}");
re!(lower_reference, r"^\$[A-Za-z_][A-Za-z0-9_]*$");
re!(bare_reference, r"^(\$[A-Z_][A-Z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$");
re!(any_reference, r"\$\{|\$[A-Za-z_(]|`|\{(?:env|file):|%[A-Za-z_][A-Za-z0-9_]*%");
re!(
    placeholder,
    r"(?i)^(<.*>|\{\{.*\}\}|\[.*\]|\.{3,}|x{3,}|\*+|your[-_ ].*|your.*(key|token|secret|password|pass|here)|(my|insert|enter|replace|paste|change|add)[-_ ].*(key|token|secret|password|here|me)|changeme|example|todo|redacted)$"
);
// A known prefix in front of a placeholder, as in `ghp_xxxxxxxx`.
re!(key_prefix, r"^[A-Za-z]{2,6}[-_]");
re!(inner_password, r"(?i)(?:^|[;&\s])(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*([^;&\s]{4,})");
re!(auth_word, r"(?i)^(bearer|token|basic|api-?key)(\s+|$)");
re!(setting_word, r"(?i)^(true|false|yes|no|on|off|none|null|auto|default|required|optional|oauth2?|basic|bearer|\d{1,3})$");
re!(aws_secret, r"^[A-Za-z0-9/+=]{40}$");
re!(
    file_path,
    r"^(~|\.{1,2}|\$[A-Za-z_]\w*)/|^/(run|var|etc|home|Users|opt|tmp|usr|root|mnt|private|Library|secrets)/|^[A-Za-z]:\\|^/?[\w.-]+(/[\w.@-]+)+\.[A-Za-z0-9]{1,8}$|^[\w.-]+\.(json|pem|key|crt|cer|p12|pfx|txt|env|ya?ml|toml|ini|conf)$"
);
re!(brace_path_prefix, r"^(?:\$\{[^}]*\}|\{(?:env|file):[^}]*\})[/\\]");
re!(
    brace_ext_path_suffix,
    r"^/(?:[\w.-]+/)*[\w.-]+\.(?:json|pem|key|crt|cer|p12|pfx|txt|env|ya?ml|toml|ini|conf)$"
);
re!(
    brace_dotdir_path_suffix,
    r"^/\.(?:ssh|aws|gnupg|kube|config)(/[\w.@-]+(?:/[\w.@-]+)*)$"
);
re!(
    win_user_dotdir_path,
    r"^[A-Za-z]:/Users/[\w.-]+(/\.(?:ssh|aws|gnupg|kube|config)/[\w.@-]+(?:/[\w.@-]+)*)$"
);
re!(maybe_path, r"^/[^/]+/");
re!(joining, r"^[A-Za-z]*[^A-Za-z0-9]*$");
re!(link, r"(?i)^[a-z][a-z0-9+.-]*://");
re!(camel, r"([a-z])([A-Z])");
re!(npm_name, r"(?i)^(@[a-z0-9._~-]+/)?[a-z0-9._~-]+$");
re!(npm_exact, r"^v?\d+\.\d+\.\d+([-+][\w.+-]+)?$");
re!(npm_address, r"(?i)^[a-z+]+:|^[^@/]+/[^/]");
re!(pypi_name, r"(?i)^[a-z0-9._-]+$");
re!(pypi_exact, r"===?\s*[\w.+!-]+$|@\s*\d+(\.\d+)+[\w.+-]*$");
re!(pypi_address, r"(?i)^(git\+|https?:)|@\s*(git\+|https?:)");
re!(commit, r"(?i)[#@][0-9a-f]{40}($|#)");
re!(digest, r"(?i)@sha256:[0-9a-f]{64}$");
re!(image_name, r"^[\w./:-]+$");
re!(pair, r"(?s)^(?:-H|--?headers?[= ])?(?:--?)?([\w-]+)(?:=|:\s*)(.+)$");
re!(flag, r"^--?([\w-]+)$");
re!(assignment, r"^[A-Za-z_][A-Za-z0-9_]*=");

pub fn looks_secret(text: &str) -> bool {
    secret_value().find_iter(text).any(|m| {
        let v = m.as_str().trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        match v.split_once("://").and_then(|(_, r)| r.trim_end_matches('@').split_once(':')) {
            Some((_, password)) => !is_placeholder(password) && !matches!(password, "password" | "pass" | "PASSWORD" | "PASS"),
            None => !is_placeholder(v),
        }
    })
}
fn is_placeholder(v: &str) -> bool {
    let mut rest = v;
    for _ in 0..2 {
        if placeholder().is_match(rest) {
            return true;
        }
        rest = key_prefix().find(rest).map_or(rest, |m| &rest[m.end()..]);
    }
    placeholder().is_match(rest)
}
/// Whether a setting with this name usually holds a secret, and how surely.
fn secret_named(name: &str) -> (bool, bool) {
    let name = camel().replace_all(name, "${1}_${2}");
    let strong = strong_name().is_match(&name);
    ((strong || weak_name().is_match(&name)) && !not_secret_name().is_match(&name), strong)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Sign {
    No,
    Reference,
    Unclear,
    Literal,
}

fn is_encoded_secret(value: &str) -> bool {
    let mixed = value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_uppercase())
        && value.bytes().any(|b| b.is_ascii_lowercase());
    // Keys in base64 can start with a slash.
    value.contains(['+', '=']) || (aws_secret().is_match(value) && mixed)
}

fn is_brace_path_suffix(value: &str) -> bool {
    let normalized = value.replace('\\', "/");
    let Some(after_slash) = normalized.strip_prefix('/') else {
        return false;
    };
    if after_slash.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..") {
        return false;
    }
    if brace_ext_path_suffix().is_match(&normalized) {
        return true;
    }
    brace_dotdir_path_suffix()
        .captures(&normalized)
        .is_some_and(|c| !is_encoded_secret(&c[1]) && !is_encoded_secret(&c[1][1..]))
}

fn is_windows_forward_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'/' {
        return false;
    }
    if is_brace_path_suffix(&value[2..]) {
        return true;
    }
    win_user_dotdir_path()
        .captures(value)
        .is_some_and(|c| is_brace_path_suffix(&c[1]))
}

/// Is a secret itself written here, or a pointer to where it lives?
fn judge(name: &str, raw: &str) -> Sign {
    let raw = raw.trim();
    let bare = braces().replace_all(raw, "");
    // `${X:-abc}` writes abc in the file, so abc is judged like any value.
    let mut sign = with_default().captures_iter(raw).map(|c| judge(name, &c[1])).max().unwrap_or(Sign::No);
    if looks_secret(&bare) {
        return Sign::Literal;
    }
    if let Some(c) = inner_password().captures(&bare) {
        sign = sign.max(judge("PASSWORD", &c[1]));
    }
    if raw.starts_with('{') && !raw.starts_with("{env:") && !raw.starts_with("{file:") {
        if let Ok(Value::Object(m)) = serde_json::from_str::<Value>(raw) {
            return m.iter().filter_map(|(k, v)| Some(judge(k, v.as_str()?))).max().unwrap_or(Sign::No);
        }
    }
    let (secret, strong) = secret_named(name);
    if !secret {
        return sign;
    }
    let value = auth_word().replace(bare.trim(), "");
    let value = value.trim();
    let encoded = is_encoded_secret(value);
    if braces().is_match(raw) && !is_placeholder(raw) {
        if !encoded && brace_path_prefix().is_match(raw) && is_brace_path_suffix(value) {
            return sign.max(Sign::Reference);
        }
        return sign.max(match value.chars().count() {
            _ if joining().is_match(value) && value.len() < 8 => Sign::Reference,
            n if n >= 12 => Sign::Literal,
            _ => Sign::Unclear,
        });
    }
    if value.is_empty() || value.eq_ignore_ascii_case(name.trim_start_matches('-')) || is_placeholder(value) || setting_word().is_match(value) {
        return sign;
    }
    if bare_reference().is_match(value) || (value.starts_with("$(") && value.ends_with(')')) || (value.len() > 2 && value.starts_with('`') && value.ends_with('`')) {
        return sign.max(Sign::Reference);
    }
    // `$ecretWord` reads as a reference to some, and is a password to others.
    if lower_reference().is_match(value) {
        return sign.max(Sign::Unclear);
    }
    if !encoded && (file_path().is_match(value) || is_windows_forward_path(value)) {
        return sign.max(Sign::Reference);
    }
    if !encoded && maybe_path().is_match(value) {
        return sign.max(Sign::Unclear);
    }
    if link().is_match(value) {
        return sign;
    }
    sign.max(match value.chars().count() {
        n if n >= 8 || (strong && n >= 4) => Sign::Literal,
        _ if value.bytes().all(|b| b.is_ascii_alphabetic()) => Sign::No,
        _ => Sign::Unclear,
    })
}

fn setting_name(n: &str) -> String {
    let plain = !n.is_empty() && n.len() <= 80 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b));
    if plain && !looks_secret(n) { n.to_string() } else { "a setting".into() }
}

/// Names are free text. One that looks like a secret is not kept.
pub fn label(raw: &str) -> Option<String> {
    (!raw.trim().is_empty() && raw.chars().count() <= 128 && !looks_secret(raw)).then(|| raw.to_string())
}

pub fn is_loopback(h: &str) -> bool {
    use std::net::IpAddr;
    let short = h.strip_prefix("127.").is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    let local = |i: IpAddr| i.is_loopback() || i.is_unspecified();
    h == "localhost"
        || h.ends_with(".localhost")
        || short
        || h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|i| match i {
            IpAddr::V6(v) => local(i) || v.to_ipv4_mapped().is_some_and(|m| local(IpAddr::V4(m))),
            _ => local(i),
        })
}

struct Address {
    scheme: Scheme,
    host: Option<String>,
    secret: Sign,
}

/// Scheme and host only. Sign-in parts, paths and queries are dropped.
fn address(raw: &str) -> Address {
    let unknown = |scheme, secret| Address { scheme, host: None, secret };
    let bare = braces().replace_all(raw.trim(), "");
    let mut secret = if looks_secret(&bare) || with_default().captures_iter(raw).any(|c| looks_secret(&c[1])) { Sign::Literal } else { Sign::No };
    let Some((scheme, rest)) = raw.trim().split_once("://") else { return unknown(Scheme::Unknown, secret) };
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => Scheme::Http,
        "https" | "wss" => Scheme::Https,
        s if any_reference().is_match(s) => Scheme::Unknown,
        _ => Scheme::Other,
    };
    let query = raw.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or("")).unwrap_or("");
    for (k, v) in query.split('&').filter_map(|p| p.split_once('=')) {
        secret = secret.max(judge(k, v));
    }
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(end);
    let host = match authority.rsplit_once('@') {
        None => authority,
        Some((user, host)) => {
            let user = braces().replace_all(user, "");
            if user.len() >= 20 && user.bytes().any(|b| b.is_ascii_digit()) {
                secret = Sign::Literal;
            }
            // A second `@` means part of a password may be standing in for the host.
            if after.contains('@') {
                return unknown(scheme, Sign::Literal);
            }
            host
        }
    };
    let host = if host.starts_with('[') { host.find(']').map(|e| &host[..=e]).unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // `https://part-of-a-password/x@real.example.com` isn't a host either.
    if !host.contains('.') && after.contains('@') && !is_loopback(&host) {
        return unknown(scheme, secret.max(Sign::Unclear));
    }
    let odd_number = host.bytes().all(|b| b.is_ascii_digit() || b == b'.') && host.parse::<std::net::Ipv4Addr>().is_err() && !is_loopback(&host);
    let ok = !host.is_empty() && host.len() <= 253 && !odd_number && !any_reference().is_match(&host) && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:[]".contains(&b)) && !looks_secret(&host);
    Address { scheme, host: ok.then_some(host), secret }
}

struct Start {
    runs: Runs,
    package: Option<String>,
    pin: Pin,
    /// For a bridge: the words after its name.
    bridge: Option<Vec<String>>,
}
const PROGRAM: Start = Start { runs: Runs::Program, package: None, pin: Pin::NotApplicable, bridge: None };
const UNKNOWN: Start = Start { runs: Runs::Unknown, package: None, pin: Pin::Unknown, bridge: None };

/// How a launcher's options are read. An option in none of these lists might
/// take the next word, so the package after it can't be named.
struct Options {
    /// Names the package to run.
    main: &'static [&'static str],
    /// Adds another package next to it.
    extra: &'static [&'static str],
    valued: &'static [&'static str],
    flags: &'static [&'static str],
}
const NPM: Options = Options {
    main: &["-p", "--package"],
    extra: &[],
    valued: &["--registry", "--cache", "--prefix", "--userconfig", "--globalconfig", "--loglevel", "--node-options", "--script-shell", "--shell", "--workspace", "-C", "--dir", "--filter"],
    flags: &[
        "-y", "--yes", "--no", "-q", "--quiet", "-s", "--silent", "--prefer-offline", "--prefer-online", "--offline", "--ignore-existing", "--no-install", "--ignore-scripts", "--verbose", "-d", "--legacy-peer-deps", "-f",
        "--force", "--foreground-scripts", "--bun", "--no-audit", "--no-fund", "--no-update-notifier",
    ],
};
const PY: Options = Options {
    main: &["--from", "--spec"],
    extra: &["--with"],
    valued: &[
        "-p", "--python", "-i", "--index", "--index-url", "--default-index", "--extra-index-url", "--find-links", "-f", "--index-strategy", "--keyring-provider", "--prerelease", "--resolution", "--exclude-newer", "--link-mode",
        "--cache-dir", "--env-file", "--config-file", "--directory", "--project", "--with-editable", "--with-requirements", "--constraints", "-c", "--overrides", "--python-preference", "--refresh-package", "--upgrade-package", "-P",
        "--reinstall-package", "--color", "--config-setting", "-C", "--torch-backend", "--allow-insecure-host", "--no-binary-package", "--no-build-package", "--pip-args",
    ],
    flags: &[
        "-q", "--quiet", "-v", "--verbose", "--refresh", "--isolated", "--no-cache", "-n", "--offline", "--native-tls", "--system-certs", "--no-config", "--no-progress", "--reinstall", "--managed-python", "--no-managed-python",
        "--no-python-downloads", "--pre", "--upgrade", "-U", "--no-index", "--no-env-file", "--compile-bytecode", "--pypackages",
    ],
};

/// Steps over the options at the front. `None` when one isn't recognised.
fn skip_options<'a>(o: &Options, args: &'a [String], mut named: impl FnMut(&'a str, bool)) -> Option<usize> {
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str).filter(|a| a.starts_with('-')) {
        i += 1;
        if a == "--" {
            break;
        }
        let (name, inline) = a.split_once('=').map_or((a, None), |(n, v)| (n, Some(v)));
        let (main, extra) = (o.main.contains(&name), o.extra.contains(&name));
        if main || extra || o.valued.contains(&name) {
            let value = match inline {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i - 1)?
                }
            };
            if main || extra {
                named(value, main);
            }
        } else if inline.is_none() && !o.flags.contains(&name) {
            return None;
        }
    }
    Some(i)
}

/// Name and whether it is fixed. `None` for a folder on this computer.
type Spec = Option<(Option<String>, bool)>;
fn local_path(s: &str) -> bool {
    s.starts_with('.') || s.starts_with('/') || s.starts_with('~') || s.starts_with("file:")
}
fn npm(s: &str) -> Spec {
    if local_path(s) {
        return None;
    }
    if npm_address().is_match(s) {
        return Some((None, commit().is_match(s)));
    }
    let (name, version) = match s.rfind('@') {
        Some(at) if at > 0 => (&s[..at], &s[at + 1..]),
        _ => (s, ""),
    };
    Some((npm_name().is_match(name).then(|| name.to_string()), npm_exact().is_match(version)))
}
fn pypi(s: &str) -> Spec {
    if local_path(s) {
        return None;
    }
    if pypi_address().is_match(s) {
        return Some((None, commit().is_match(s)));
    }
    let name = s.split(['=', '<', '>', '~', '!', '@', '[', ';', ' ']).next().unwrap_or("");
    Some((pypi_name().is_match(name).then(|| name.to_string()), pypi_exact().is_match(s) && !s.ends_with('*')))
}

/// `uv run` starts a local project. Only `--with` fetches a package by name.
const UV_RUN: Options = Options {
    main: &[],
    extra: &["--with"],
    valued: PY.valued,
    flags: &[
        "-q", "--quiet", "-v", "--verbose", "--refresh", "--isolated", "--no-cache", "-n", "--offline", "--native-tls", "--no-config", "--no-progress", "--frozen", "--locked", "--no-sync", "--no-project", "--script", "-s", "--active", "--no-dev",
        "--dev", "--all-extras", "--all-groups", "--exact", "--no-editable", "--managed-python", "--no-managed-python", "--upgrade", "-U", "--no-env-file", "-m", "--module",
    ],
};
const UV_RUN_VALUED: [&str; 5] = ["--extra", "--group", "--only-group", "--no-group", "--package"];
fn uv_run(args: &[String]) -> Start {
    let args: Vec<String> = args.iter().enumerate().filter(|(i, a)| !UV_RUN_VALUED.contains(&a.as_str()) && !(*i > 0 && UV_RUN_VALUED.contains(&args[i - 1].as_str()))).map(|(_, a)| a.clone()).collect();
    let mut with = Vec::new();
    if skip_options(&UV_RUN, &args, |v, _| with.extend(v.split(','))).is_none() {
        return UNKNOWN;
    }
    if with.is_empty() { PROGRAM } else { packages(Runs::Pypi, &PY, &with.iter().flat_map(|w| ["--from".to_string(), w.to_string()]).collect::<Vec<_>>(), pypi) }
}

fn packages(runs: Runs, o: &Options, args: &[String], read: fn(&str) -> Spec) -> Start {
    let unknown = Start { runs, ..UNKNOWN };
    let (mut main, mut extra) = (Vec::new(), Vec::new());
    let Some(i) = skip_options(o, args, |v, is_main| if is_main { main.push(v) } else { extra.extend(v.split(',')) }) else { return unknown };
    let mut rest = i;
    if main.is_empty() {
        main.extend(args.get(i).map(String::as_str));
        rest += 1;
    }
    if main.is_empty() || main.iter().chain(&extra).any(|s| any_reference().is_match(s) || s.starts_with('-') || looks_secret(s)) {
        return unknown;
    }
    let first = read(main[0]);
    let all: Vec<_> = main.iter().chain(&extra).filter_map(|s| read(s)).collect();
    if all.is_empty() {
        return PROGRAM;
    }
    let pin = if all.iter().all(|(_, p)| *p) { Pin::Fixed } else { Pin::Mutable };
    let package = first.and_then(|(n, _)| n);
    let bridge = package.as_deref().is_some_and(|p| BRIDGES.contains(&p)).then(|| args.get(rest..).unwrap_or(&[]).to_vec());
    Start { runs, package, pin, bridge }
}

/// What Deno loads, split at its scheme. Deno reads it as a web address does:
/// capitals and stray control characters make no difference.
fn specifier(s: &str) -> (String, String) {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    s.trim().split_once(':').map_or((String::new(), s.clone()), |(scheme, rest)| (scheme.to_ascii_lowercase(), rest.into()))
}
/// A package named the way Deno names one.
fn fetched(s: &str) -> bool {
    matches!(specifier(s).0.as_str(), "npm" | "jsr")
}
/// Code that isn't a file on this computer.
fn remote(s: &str) -> bool {
    fetched(s) || matches!(specifier(s).0.as_str(), "http" | "https" | "data" | "blob")
}
/// Options that take the next word.
const DENO_VALUED: [&str; 23] = [
    "-c", "--config", "--import-map", "--importmap", "--cert", "--location", "--seed", "--ext", "--preload", "--import", "--require", "--conditions", "--lock", "--min-dep-age", "--minimum-dependency-age", "--inspect-publish-uid",
    "--cpu-prof-dir", "--cpu-prof-name", "--cpu-prof-interval", "--port", "--host", "-L", "--log-level",
];
const DENO_FLAGS: [&str; 20] = [
    "--quiet", "--reload", "--check", "--frozen", "--frozen-lockfile", "--cached-only", "--watch", "--watch-hmr", "--hmr", "--watch-exclude", "--vendor", "--node-modules-dir", "--env", "--env-file", "--coverage", "--parallel", "--open",
    "--tunnel", "--cpu-prof", "--use-env-proxy",
];
const DENO_LOADS: [&str; 7] = ["-c", "--config", "--import-map", "--importmap", "--preload", "--import", "--require"];
/// Options whose value names something Deno may use, not something it loads.
const DENO_NAMES: [&str; 7] = ["--allow-", "--deny-", "--ignore-", "--reload", "-r", "--location", "--unsafely-"];
/// Whether an option here loads code from elsewhere. `run` can be left out.
fn deno_loads(args: &[String]) -> bool {
    (0..args.len()).any(|i| {
        let (name, value) = args[i].split_once('=').map_or((args[i].as_str(), args.get(i + 1).map(String::as_str)), |(n, v)| (n, Some(v)));
        DENO_LOADS.contains(&name) && value.is_some_and(|v| v.split(',').any(remote) || any_reference().is_match(v))
    })
}
/// Deno starts a file on this computer, or a package written `npm:name@version/path`.
fn deno(base: &str, args: &[String]) -> Start {
    let (mut only_packages, mut chosen) = (base == "dx", base == "dx");
    // Whether every option is known, and whether one of them loads something too.
    let (mut known, mut loads) = (true, false);
    let mut i = 0;
    let target = loop {
        let Some(a) = args.get(i).map(String::as_str) else { return UNKNOWN };
        i += 1;
        if a == "--" {
            i += 1;
            break match args.get(i - 1) {
                Some(a) => a.as_str(),
                None => return UNKNOWN,
            };
        }
        if let Some(letters) = a.strip_prefix('-') {
            let (name, inline) = a.split_once('=').map_or((a, None), |(n, v)| (n, Some(v)));
            let valued = DENO_VALUED.contains(&name);
            let short = letters.chars().all(|c| "ARWNESIPqrt".contains(c));
            let plain = ["--allow-", "--deny-", "--ignore-", "--no-", "--unstable", "--inspect"].iter().any(|p| name.starts_with(p));
            known &= inline.is_some() || valued || short || plain || DENO_FLAGS.contains(&name);
            let value = inline.or_else(|| args.get(i).filter(|_| valued).map(String::as_str));
            i += usize::from(valued && inline.is_none());
            loads |= !DENO_NAMES.iter().any(|n| name.starts_with(n)) && value.is_some_and(|v| v.split(',').any(remote));
            continue;
        }
        match a {
            "run" | "serve" | "watch" | "x" if !chosen => (chosen, only_packages) = (true, a == "x"),
            // The program itself is in the next words.
            "eval" if !chosen => return if args.iter().any(|w| ["npm:", "jsr:", "://"].iter().any(|s| w.to_ascii_lowercase().contains(s))) { UNKNOWN } else { PROGRAM },
            a => break a,
        }
    };
    let rest = &args[i..];
    // After an option Reach doesn't know, a later word may be what starts.
    if loads || deno_loads(&args[..i]) || (!known && rest.iter().any(|a| remote(a))) {
        return UNKNOWN;
    }
    if let ("npm", name) = (specifier(target).0.as_str(), specifier(target).1) {
        let name = name.trim_start_matches('/');
        let scope = if name.starts_with('@') { name.find('/').map_or(0, |n| n + 1) } else { 0 };
        let end = name[scope..].find('/').map_or(name.len(), |n| scope + n);
        let mut line = vec![name[..end].to_string()];
        line.extend_from_slice(rest);
        return packages(Runs::Npm, &NPM, &line, npm);
    }
    if only_packages || remote(target) || target.contains("://") || any_reference().is_match(target) || rest.iter().any(|a| fetched(a)) { UNKNOWN } else { PROGRAM }
}

const DOCKER: Options = Options {
    main: &[],
    extra: &[],
    valued: &[
        "--add-host", "--annotation", "--attach", "--blkio-weight", "--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-shares", "--cpus", "--cpuset-cpus", "--device", "--dns",
        "--dns-option", "--dns-search", "--domainname", "--entrypoint", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd", "--health-interval", "--health-retries", "--health-timeout", "--hostname", "--ip", "--ipc",
        "--isolation", "--label", "--label-file", "--link", "--log-driver", "--log-opt", "--mac-address", "--memory", "--memory-reservation", "--memory-swap", "--mount", "--name", "--net", "--network", "--network-alias", "--oom-score-adj",
        "--pid", "--pids-limit", "--platform", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "--user", "--userns", "--uts",
        "--volume", "--volume-driver", "--volumes-from", "--workdir", "-a", "-c", "-e", "-h", "-l", "-m", "-p", "-u", "-v", "-w", "-ie", "-ite", "-iv", "-itv", "-ip", "-itp",
    ],
    flags: &["-i", "-t", "-it", "-ti", "-d", "-di", "-id", "-dit", "-P", "-q", "--rm", "--interactive", "--tty", "--detach", "--init", "--privileged", "--read-only", "--publish-all", "--no-healthcheck", "--sig-proxy", "--oom-kill-disable", "--quiet"],
};
fn docker(args: &[String]) -> Start {
    let unknown = Start { runs: Runs::Docker, ..UNKNOWN };
    let Some(image) = skip_options(&DOCKER, args, |_, _| {}).and_then(|i| args.get(i)).filter(|s| !any_reference().is_match(s) && !looks_secret(s)) else { return unknown };
    let plain = image.split('@').next().unwrap_or("");
    let name = match plain.rsplit_once(':') {
        Some((n, tag)) if !tag.contains('/') => n,
        _ => plain,
    };
    Start {
        runs: Runs::Docker,
        package: image_name().is_match(name).then(|| name.to_string()),
        // A tag can be moved to another image. Only a digest can't.
        pin: if digest().is_match(image) { Pin::Fixed } else { Pin::Mutable },
        bridge: None,
    }
}

/// Splits a shell line into commands joined by `&&`. `None` for anything that
/// needs a real shell to understand.
fn shell_words(line: &str) -> Option<Vec<Vec<String>>> {
    let mut all = vec![vec![]];
    let (mut word, mut open, mut quote) = (String::new(), false, None);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => word.push(c),
            (_, '`' | '\\') => return None,
            (_, '$') if chars.peek() == Some(&'(') => return None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => (quote, open) = (Some(c), true),
            (None, '|' | ';' | '(' | ')' | '<' | '>' | '\n') => return None,
            (None, '&') if chars.next() == Some('&') => {
                if open {
                    all.last_mut()?.push(std::mem::take(&mut word));
                }
                open = false;
                all.push(vec![]);
            }
            (None, '&') => return None,
            (None, c) if c.is_whitespace() => {
                if open {
                    all.last_mut()?.push(std::mem::take(&mut word));
                }
                open = false;
            }
            (None, c) => {
                word.push(c);
                open = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if open {
        all.last_mut()?.push(word);
    }
    Some(all)
}

fn shell(line: &str, depth: u8) -> Start {
    let Some(mut commands) = shell_words(&line.replace("2>/dev/null", "")) else { return UNKNOWN };
    let last = commands.pop().unwrap_or_default();
    // Only steps that change folder or settings may come first.
    let harmless = |c: &Vec<String>| c.first().is_some_and(|w| matches!(w.as_str(), "cd" | "nvm" | "fnm" | "export" | "source" | "." | "set") || assignment().is_match(w));
    if !commands.iter().all(harmless) {
        return UNKNOWN;
    }
    let skip = last.iter().take_while(|w| *w == "exec" || assignment().is_match(w)).count();
    last[skip..].split_first().map_or(UNKNOWN, |(c, a)| start(c, a, depth + 1))
}

/// Programs that set something up and then start the rest of the line.
const WRAPPERS: [&str; 20] = [
    "op", "doppler", "dotenv", "dotenvx", "mise", "timeout", "gtimeout", "sudo", "nice", "nohup", "time", "caffeinate", "infisical", "aws-vault", "chamber", "envchain", "varlock", "direnv", "xvfb-run", "stdbuf",
];
/// Whether the words here fetch and run a package or image.
fn launches(a: &[String]) -> bool {
    let next = |want: &[&str]| a[1..].iter().take(4).any(|w| want.contains(&w.as_str()));
    match a[0].rsplit('/').next().unwrap_or_default() {
        "npx" | "bunx" | "pnpx" | "uvx" => true,
        "docker" | "podman" | "pipx" | "uv" => next(&["run"]),
        "pnpm" | "yarn" => next(&["dlx"]),
        "bun" | "npm" => next(&["x", "exec"]),
        // What its options load counts too, so they're read as they are for Deno itself.
        base @ ("deno" | "dx") => a.iter().any(|w| remote(w)) || deno_loads(a) || ((base == "dx" && a.len() > 1 || next(&["run", "serve", "watch", "x", "eval"])) && deno(base, &a[1..]).runs != Runs::Program),
        _ => false,
    }
}
fn other_program(base: &str, args: &[String], depth: u8) -> Start {
    if BRIDGES.contains(&base) {
        return Start { bridge: Some(args.to_vec()), ..PROGRAM };
    }
    let wrapper = WRAPPERS.contains(&base);
    if let Some(i) = (0..args.len()).find(|i| launches(&args[*i..])) {
        return if wrapper { start(&args[i], &args[i + 1..], depth + 1) } else { UNKNOWN };
    }
    // The launcher may sit inside one quoted word.
    let hidden = args.iter().any(|a| {
        let w: Vec<String> = a.split_whitespace().map(|w| w.trim_matches(['"', '\'']).to_string()).collect();
        w.len() > 1 && (0..w.len()).any(|i| launches(&w[i..]))
    });
    match args.iter().position(|a| a == "--") {
        _ if hidden => UNKNOWN,
        Some(i) if wrapper && i + 1 < args.len() => start(&args[i + 1], &args[i + 2..], depth + 1),
        _ => PROGRAM,
    }
}

/// What a bridge connects to, or the tool it starts.
fn follow(s: Start) -> (Start, Option<Address>) {
    let Some(rest) = &s.bridge else { return (s, None) };
    let stdio = rest.iter().position(|a| a == "--stdio").and_then(|i| rest.get(i + 1)).map(|l| shell(l, 1));
    let inner = stdio.or_else(|| (0..rest.len()).find(|i| launches(&rest[*i..])).map(|i| start(&rest[i], &rest[i + 1..], 1)));
    if let Some(inner) = inner {
        // The less certain of the two decides.
        let worse = |p: Pin| match p {
            Pin::NotApplicable => 0,
            Pin::Fixed => 1,
            Pin::Mutable => 2,
            Pin::Unknown => 3,
        };
        return (if worse(inner.pin) > worse(s.pin) { inner } else { s }, None);
    }
    let to = rest.iter().find(|a| link().is_match(a)).map_or(Address { scheme: Scheme::Unknown, host: None, secret: Sign::No }, |u| address(u));
    (s, Some(to))
}

fn start(command: &str, args: &[String], depth: u8) -> Start {
    if depth > 4 {
        return UNKNOWN;
    }
    let base = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let base = base.strip_suffix(".cmd").or_else(|| base.strip_suffix(".exe")).unwrap_or(base);
    if any_reference().is_match(base) || base.contains('}') {
        return UNKNOWN;
    }
    // Options may come before the subcommand.
    let after = |o: &Options| skip_options(o, args, |_, _| {}).map(|i| &args[i..]);
    let word = |a: &[String], i: usize| a.get(i).cloned().unwrap_or_default();
    match base {
        "" => UNKNOWN,
        "npx" | "bunx" | "pnpx" => packages(Runs::Npm, &NPM, args, npm),
        "pnpm" | "yarn" | "bun" | "npm" => match after(&NPM) {
            Some(a) if matches!((base, word(a, 0).as_str()), ("npm", "exec" | "x") | ("pnpm" | "yarn", "dlx") | ("bun", "x")) => packages(Runs::Npm, &NPM, &a[1..], npm),
            Some(_) => PROGRAM,
            None => UNKNOWN,
        },
        "deno" | "dx" => deno(base, args),
        "uvx" => packages(Runs::Pypi, &PY, args, pypi),
        "pipx" | "uv" => match after(&PY) {
            Some(a) if base == "pipx" && word(a, 0) == "run" => packages(Runs::Pypi, &PY, &a[1..], pypi),
            Some(a) if base == "uv" && word(a, 0) == "tool" && word(a, 1) == "run" => packages(Runs::Pypi, &PY, &a[2..], pypi),
            Some(a) if base == "uv" && word(a, 0) == "run" => uv_run(&a[1..]),
            Some(_) => PROGRAM,
            None => UNKNOWN,
        },
        "docker" | "podman" => match (word(args, 0).as_str(), word(args, 1).as_str()) {
            ("run", _) => docker(&args[1..]),
            ("container", "run") => docker(&args[2..]),
            (a, _) if a.starts_with('-') => UNKNOWN,
            _ => PROGRAM,
        },
        "env" => {
            let n = args.iter().take_while(|a| *a == "-i" || assignment().is_match(a)).count();
            args.get(n).filter(|a| !a.starts_with('-')).map_or(UNKNOWN, |c| start(c, &args[n + 1..], depth + 1))
        }
        "cmd" if word(args, 0).eq_ignore_ascii_case("/c") => args.get(1).map_or(UNKNOWN, |c| start(c, &args[2..], depth + 1)),
        "sh" | "bash" | "zsh" => match args.iter().position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c')) {
            Some(c) => args.get(c + 1).map_or(UNKNOWN, |l| shell(l, depth)),
            None if args.is_empty() => UNKNOWN,
            None => PROGRAM,
        },
        _ => other_program(base, args, depth),
    }
}

#[derive(Default)]
struct Secrets {
    literal: BTreeSet<String>,
    unclear: bool,
    refers: bool,
}
impl Secrets {
    fn add(&mut self, name: &str, sign: Sign) {
        match sign {
            Sign::Literal => drop(self.literal.insert(setting_name(name))),
            Sign::Unclear => self.unclear = true,
            Sign::Reference => self.refers = true,
            Sign::No => {}
        }
    }
    /// Every named value in the entry, at any depth.
    fn walk(&mut self, name: &str, v: &Value) {
        match v {
            Value::String(s) if link().is_match(s) => self.add(name, address(s).secret.max(judge(name, s))),
            Value::String(s) => self.add(name, judge(name, s)),
            Value::Number(n) => self.add(name, judge(name, &n.to_string())),
            Value::Array(a) => a.iter().for_each(|x| self.walk(name, x)),
            Value::Object(m) => {
                for (k, x) in m {
                    match k.as_str() {
                        // These name environment variables, not values.
                        "bearer_token_env_var" | "env_http_headers" | "env_vars" => self.refers = true,
                        _ => self.walk(k, x),
                    }
                }
            }
            _ => {}
        }
    }
    fn words(&mut self, line: &[String]) {
        let mut taken = false;
        for (i, a) in line.iter().enumerate() {
            // The value of the option before it, already judged.
            if std::mem::take(&mut taken) {
                continue;
            }
            if link().is_match(a) {
                self.add("web address", address(a).secret);
                continue;
            }
            if let Some(c) = pair().captures(a) {
                let sign = if link().is_match(&c[2]) { address(&c[2]).secret } else { judge(&c[1], &c[2]) };
                // In `abc123:value` the first part may itself be private.
                let named = a.contains('=') || !c[1].bytes().any(|b| b.is_ascii_digit());
                self.add(if named { &c[1] } else { "command line" }, sign);
                continue;
            }
            if looks_secret(a) {
                self.add("command line", Sign::Literal);
            }
            let next = line.get(i + 1).filter(|n| !n.starts_with('-') && !link().is_match(n));
            if let (Some(c), Some(n)) = (flag().captures(a), next) {
                if matches!(&c[1], "e" | "env") {
                    if strong_name().is_match(n) && !n.contains('=') {
                        self.refers = true;
                    }
                } else {
                    self.add(&c[1], judge(&c[1], n));
                    taken = secret_named(&c[1]).0;
                }
            }
        }
    }
}

/// Programs that connect to the address they are given.
const BRIDGES: [&str; 3] = ["mcp-remote", "supergateway", "mcp-proxy"];

pub fn read(family: Family, source: &str, scope: Scope, raw_label: &str, ordinal: usize, value: &Value) -> Server {
    let label = label(raw_label);
    let mut out = Server {
        confidence: crate::model::Confidence::Derived,
        id: label.as_deref().map_or_else(|| unnamed_server_id(family, source, scope, ordinal), |l| server_id(family, source, scope, l)),
        family,
        source: source.into(),
        scope,
        label,
        runs: Runs::Unknown,
        package: None,
        pin: Pin::Unknown,
        scheme: None,
        host: None,
        secret: Secret::Unclear,
        literal_in: vec![],
        enabled: true,
    };
    let Some(m) = value.as_object() else { return out };
    out.enabled = m.get("disabled") != Some(&Value::Bool(true)) && m.get("enabled") != Some(&Value::Bool(false));

    let mut understood = true;
    let mut line: Vec<String> = Vec::new();
    match m.get("command") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) => line.push(c.clone()),
        Some(Value::Array(a)) => {
            understood = false;
            line.extend(a.iter().filter_map(Value::as_str).map(String::from));
        }
        Some(_) => understood = false,
    }
    match m.get("args") {
        None | Some(Value::Null) => {}
        Some(Value::Array(a)) => {
            understood &= a.iter().all(|x| x.is_string() || x.is_number());
            line.extend(a.iter().map(|x| x.as_str().map_or_else(|| x.to_string(), String::from)));
        }
        Some(other) => {
            understood = false;
            line.extend(other.as_str().unwrap_or_default().split_whitespace().map(String::from));
        }
    }
    // Some clients accept the whole line as the command.
    let whole = line.len() == 1 && line[0].contains(' ') && !line[0].starts_with('/');

    let mut found = Secrets::default();
    for v in ["env", "environment", "headers", "http_headers"].iter().filter_map(|k| m.get(*k)).filter(|v| !v.is_null() && !v.is_object()) {
        found.unclear = true;
        let words = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        match v {
            Value::Array(a) => found.words(&a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>()),
            _ => found.words(&words(v.as_str().unwrap_or_default())),
        }
    }
    for (k, v) in m.iter().filter(|(k, _)| !matches!(k.as_str(), "command" | "args")) {
        let name = if matches!(k.as_str(), "url" | "httpUrl" | "http_url" | "serverUrl") { "web address" } else { k };
        found.walk(name, &serde_json::json!({ name: v }));
    }
    found.words(&line);
    for a in line.iter().filter(|a| a.contains(' ')) {
        let inner: Vec<String> = a.split_whitespace().map(|w| w.trim_matches(['"', '\'']).to_string()).collect();
        found.words(&inner);
    }
    if found.literal.len() > 1 {
        found.literal.remove("command line");
    }

    let url = ["url", "httpUrl", "http_url", "serverUrl"].iter().find_map(|k| m.get(*k)).filter(|v| !v.is_null());
    if let Some(url) = url {
        out.runs = Runs::Remote;
        out.pin = Pin::NotApplicable;
        let a = address(url.as_str().unwrap_or_default());
        out.scheme = Some(a.scheme);
        out.host = a.host;
    } else if understood {
        let s = match line.split_first() {
            None => UNKNOWN,
            Some((c, _)) if whole => shell(c, 0),
            Some((c, args)) => start(c, args, 0),
        };
        let (s, to) = follow(s);
        if let Some(a) = to {
            out.scheme = Some(a.scheme);
            out.host = a.host;
        }
        (out.runs, out.package, out.pin) = (s.runs, s.package, s.pin);
    }
    out.secret = if !found.literal.is_empty() {
        Secret::Literal
    } else if found.unclear || !understood {
        Secret::Unclear
    } else if found.refers {
        Secret::Reference
    } else {
        Secret::None
    };
    out.literal_in = found.literal.into_iter().collect();
    out
}

/// Services a well-known package usually calls. A guess from its name.
pub fn usual_host(package: &str) -> Option<&'static str> {
    const LIST: [(&str, &str); 13] = [
        ("server-github", "api.github.com"),
        ("github-mcp-server", "api.github.com"),
        ("stripe", "api.stripe.com"),
        ("linear", "api.linear.app"),
        ("notion", "api.notion.com"),
        ("slack", "slack.com"),
        ("sentry", "sentry.io"),
        ("supabase", "api.supabase.com"),
        ("atlassian", "api.atlassian.com"),
        ("jira", "api.atlassian.com"),
        ("confluence", "api.atlassian.com"),
        ("brave-search", "api.search.brave.com"),
        ("mongodb-mcp", "cloud.mongodb.com"),
    ];
    LIST.iter().find(|(n, _)| package.contains(n)).map(|(_, h)| *h)
}

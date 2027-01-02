//! How tools are started: launchers, versions, secrets, addresses and bridges.
mod common;
use common::*;
use reach::model::*;

fn one(entry: &str) -> Server {
    let h = Home::new();
    h.put(".claude.json", &servers(&format!("\"x\":{entry}")));
    server(&h.scan(), "x").clone()
}
fn cmd(line: &str) -> Server {
    let mut w = line.split(' ');
    let command = w.next().unwrap();
    one(&serde_json::json!({"command": command, "args": w.collect::<Vec<_>>()}).to_string())
}

#[test]
fn versions() {
    use Pin::*;
    use Runs::{Docker, Npm, Program, Pypi};
    let d = format!("acme/x@sha256:{}", "a".repeat(64));
    let sha = "a".repeat(40);
    for (line, runs, pin, package) in [
        ("npx -y pkg", Npm, Mutable, Some("pkg")),
        ("npx -y @a/pkg@1.2.3", Npm, Fixed, Some("@a/pkg")),
        ("npx -y @a/pkg@latest", Npm, Mutable, Some("@a/pkg")),
        ("npx pkg@^1.2.3", Npm, Mutable, Some("pkg")),
        ("npx pkg@1", Npm, Mutable, Some("pkg")),
        ("npx -y --package=@a/pkg@1.2.3 run-it", Npm, Fixed, Some("@a/pkg")),
        ("npx -p a@1.0.0 -p b run-it", Npm, Mutable, Some("a")),
        ("npx --registry https://r.example.com pkg@1.0.0", Npm, Fixed, Some("pkg")),
        ("npx ./local-server", Program, NotApplicable, None),
        ("npx github:acme/x", Npm, Mutable, None),
        (&format!("npx github:acme/x#{sha}"), Npm, Fixed, None),
        ("/opt/homebrew/bin/npx pkg", Npm, Mutable, Some("pkg")),
        ("npx.cmd pkg", Npm, Mutable, Some("pkg")),
        ("pnpm dlx pkg@2.0.0", Npm, Fixed, Some("pkg")),
        ("yarn dlx pkg", Npm, Mutable, Some("pkg")),
        ("bunx pkg", Npm, Mutable, Some("pkg")),
        ("bun x pkg@1.0.0-beta.1", Npm, Fixed, Some("pkg")),
        ("npm exec -- pkg", Npm, Mutable, Some("pkg")),
        ("npm run start", Program, NotApplicable, None),
        ("deno run npm:@a/pkg@latest", Npm, Mutable, Some("@a/pkg")),
        ("deno run -A --config deno.json npm:pkg", Npm, Mutable, Some("pkg")),
        ("deno run -R=/tmp npm:@a/pkg@1.2.3/bin/run --flag", Npm, Fixed, Some("@a/pkg")),
        ("deno run npm:/pkg@1.2.3", Npm, Fixed, Some("pkg")),
        ("deno run NPM:@a/pkg@latest", Npm, Mutable, Some("@a/pkg")),
        ("deno run Npm:@a/pkg@1.2.3", Npm, Fixed, Some("@a/pkg")),
        ("deno --quiet run npm:pkg", Npm, Mutable, Some("pkg")),
        ("deno watch npm:pkg", Npm, Mutable, Some("pkg")),
        ("deno run -- npm:pkg", Npm, Mutable, Some("pkg")),
        ("deno run --preload ./a.ts npm:pkg@1.2.3", Npm, Fixed, Some("pkg")),
        ("deno x npm:pkg@^1", Npm, Mutable, Some("pkg")),
        ("dx npm:pkg@1.2.3", Npm, Fixed, Some("pkg")),
        ("deno npm:pkg", Npm, Mutable, Some("pkg")),
        ("caffeinate deno run npm:pkg", Npm, Mutable, Some("pkg")),
        // Not something Reach can name a version for, and never quiet.
        ("deno run jsr:@a/pkg@1.2.3", Runs::Unknown, Pin::Unknown, None),
        ("deno run https://example.com/mod.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run HTTPS://example.com/mod.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run JSR:@a/pkg@1.2.3", Runs::Unknown, Pin::Unknown, None),
        ("deno run data:text/javascript,1", Runs::Unknown, Pin::Unknown, None),
        ("deno --quiet run https://example.com/mod.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --preload=https://example.com/a.ts server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --preload https://example.com/a.ts server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --preload ./a.ts --preload NPM:evil server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --import https://example.com/a.ts npm:pkg@1.2.3", Runs::Unknown, Pin::Unknown, None),
        ("deno run --require=$FILE server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --import-map=https://example.com/map.json server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --new-option value https://example.com/mod.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --new-option npm:good@1.2.3 npm:evil", Runs::Unknown, Pin::Unknown, None),
        ("deno eval import('npm:evil')", Runs::Unknown, Pin::Unknown, None),
        ("timeout 60 deno run https://example.com/mod.ts", Runs::Unknown, Pin::Unknown, None),
        ("timeout 60 deno run --preload=https://example.com/a.ts ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno run --preload=npm:evil ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno run --preload ./a.ts,npm:evil ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno run --import-map=$MAP ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno run $TOOL", Runs::Unknown, Pin::Unknown, None),
        ("timeout 60 deno --preload=https://example.com/a.ts ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno --import ./a.ts,npm:evil ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nohup deno --import-map $MAP ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("sudo deno eval --preload=https://example.com/a.ts 1", Runs::Unknown, Pin::Unknown, None),
        ("nice deno eval import('npm:evil')", Runs::Unknown, Pin::Unknown, None),
        ("corepack deno --preload=https://example.com/a.ts ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("nice deno x pkg", Runs::Unknown, Pin::Unknown, None),
        ("corepack deno run --preload=https://example.com/a.ts ./server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --new-option value npm:pkg", Runs::Unknown, Pin::Unknown, None),
        ("deno run --preload npm:evil server.ts", Runs::Unknown, Pin::Unknown, None),
        ("deno run --preload=./a.ts,npm:evil npm:pkg@1.2.3", Runs::Unknown, Pin::Unknown, None),
        ("deno run $TOOL", Runs::Unknown, Pin::Unknown, None),
        ("deno x pkg", Runs::Unknown, Pin::Unknown, None),
        ("corepack deno run npm:pkg", Runs::Unknown, Pin::Unknown, None),
        ("deno run -A server.ts --port 1", Program, NotApplicable, None),
        ("timeout 60 deno run --preload=./a.ts --allow-net=example.com:443 ./server.ts --url=https://example.com", Program, NotApplicable, None),
        ("./tool --runtime deno --port 3000", Program, NotApplicable, None),
        ("./tool --runtime deno --url=https://example.com", Program, NotApplicable, None),
        ("./tool --runtime deno", Program, NotApplicable, None),
        ("timeout 60 deno --preload=./a.ts --allow-net=example.com:443 ./server.ts --url=https://example.com", Program, NotApplicable, None),
        ("timeout 60 deno eval 1+1", Program, NotApplicable, None),
        ("timeout 60 deno task start", Program, NotApplicable, None),
        ("deno run --preload ./a.ts --location https://example.com --allow-net=example.com:443 server.ts --url https://example.com", Program, NotApplicable, None),
        ("deno run -RN --lock deno.lock --allow-scripts=npm:sharp server.ts", Program, NotApplicable, None),
        ("deno eval 1+1", Program, NotApplicable, None),
        ("deno task start", Program, NotApplicable, None),
        ("uvx mcp-server-fetch==0.6.2", Pypi, Fixed, Some("mcp-server-fetch")),
        ("uvx mcp-server-fetch", Pypi, Mutable, Some("mcp-server-fetch")),
        ("uvx mcp-server-fetch>=0.6", Pypi, Mutable, Some("mcp-server-fetch")),
        ("uvx pkg==1.*", Pypi, Mutable, Some("pkg")),
        ("uvx pkg@1.2.3", Pypi, Fixed, Some("pkg")),
        ("uvx pkg@latest", Pypi, Mutable, Some("pkg")),
        ("uvx --python 3.12 pkg==1.0", Pypi, Fixed, Some("pkg")),
        ("uvx --from git+https://github.com/a/b run-it", Pypi, Mutable, None),
        (&format!("uvx --from git+https://github.com/a/b@{sha} run-it"), Pypi, Fixed, None),
        ("uvx --from pkg[cli]==1.0 run-it", Pypi, Fixed, Some("pkg")),
        ("uv tool run pkg", Pypi, Mutable, Some("pkg")),
        ("uv run server.py", Program, NotApplicable, None),
        ("pipx run pkg", Pypi, Mutable, Some("pkg")),
        ("docker run -i --rm -e TOKEN ghcr.io/x/y:latest", Docker, Mutable, Some("ghcr.io/x/y")),
        ("docker run -i --rm localhost:5000/x", Docker, Mutable, Some("localhost:5000/x")),
        (&format!("docker run -i {d}"), Docker, Fixed, Some("acme/x")),
        // A cut-off digest pins nothing.
        ("docker run -i ghcr.io/x/y@sha256:abc", Docker, Mutable, Some("ghcr.io/x/y")),
        ("docker run --mount type=bind,src=/a,dst=/b acme/x", Docker, Mutable, Some("acme/x")),
        ("env A=b npx pkg", Npm, Mutable, Some("pkg")),
        ("npx $PKG", Npm, Pin::Unknown, None),
        ("npx -y --api-key canary-4f9a8b7c6d5e4f3a @acme/issues", Npm, Pin::Unknown, None),
        ("uvx --token canary-4f9a8b7c6d5e4f3a pkg", Pypi, Pin::Unknown, None),
        ("uvx --with requests==2.32.0 pkg", Pypi, Mutable, Some("pkg")),
        ("uvx --with requests pkg==1.0.0", Pypi, Mutable, Some("pkg")),
        ("uvx --env-file .env pkg", Pypi, Mutable, Some("pkg")),
        ("uvx --prerelease allow pkg==1.0.0", Pypi, Fixed, Some("pkg")),
        ("npx --userconfig /p pkg", Npm, Mutable, Some("pkg")),
        ("npx --loglevel error pkg@1.0.0", Npm, Fixed, Some("pkg")),
        ("pnpm --silent dlx pkg", Npm, Mutable, Some("pkg")),
        ("uv --quiet tool run pkg", Pypi, Mutable, Some("pkg")),
        (&format!("docker run --log-driver none {d}"), Docker, Fixed, Some("acme/x")),
        ("docker run --cidfile /Users/alice/secretproj/cid img", Docker, Mutable, Some("img")),
        ("docker run --something-new value img", Docker, Pin::Unknown, None),
        ("cmd /c npx -y pkg", Npm, Mutable, Some("pkg")),
        ("op run --env-file=.env -- npx -y pkg", Npm, Mutable, Some("pkg")),
        ("op run -- npx -y pkg@1.0.0", Npm, Fixed, Some("pkg")),
        ("op run -- node server.js", Program, NotApplicable, None),
        ("doppler run -- uvx pkg", Pypi, Mutable, Some("pkg")),
        ("timeout 60 npx -y pkg", Npm, Mutable, Some("pkg")),
        ("sudo docker run acme/x", Docker, Mutable, Some("acme/x")),
        ("mise exec -- npx pkg", Npm, Mutable, Some("pkg")),
        ("my-own-wrapper npx pkg", Runs::Unknown, Pin::Unknown, None),
        ("uv run --with pkg pkg", Pypi, Mutable, Some("pkg")),
        ("uv run --with mcp[cli]==1.2.0 mcp run server.py", Pypi, Fixed, Some("mcp")),
        ("uv --directory /srv/x run main.py", Program, NotApplicable, None),
        ("uv run --package a main.py", Program, NotApplicable, None),
        ("${workspaceFolder}/.venv/bin/python server.py", Program, NotApplicable, None),
        ("${HOME}/bin/srv", Program, NotApplicable, None),
        ("npx x@1.0.0 docker", Npm, Fixed, Some("x")),
        ("node server.js docker", Program, NotApplicable, None),
        ("node server.js", Program, NotApplicable, None),
        ("", Runs::Unknown, Pin::Unknown, None),
    ] {
        let s = cmd(line);
        assert_eq!((s.runs, s.pin, s.package.as_deref()), (runs, pin, package), "{line}");
    }
    let shell = |l: &str| one(&serde_json::json!({"command": "bash", "args": ["-lc", l]}).to_string());
    assert_eq!(shell("npx -y pkg").pin, Mutable);
    assert_eq!(shell("exec npx -y pkg@1.0.0").pin, Fixed);
    assert_eq!(shell("cd '/my x' && npx -y pkg").pin, Mutable);
    assert_eq!(shell("PORT=1 npx -y pkg").pin, Mutable);
    assert_eq!(shell("source ~/.nvm/nvm.sh && nvm use 20 && npx -y pkg@1.0.0").pin, Fixed);
    assert_eq!(shell("exec npx -y pkg@1.0.0 2>/dev/null").pin, Fixed);
    for l in ["setup; npx pkg", "npx pkg | tee log", "$(which npx) pkg", "install-it && npx pkg", "npx 'pkg"] {
        assert_eq!(shell(l).runs, Runs::Unknown, "{l}");
    }
    assert_eq!(one(r#"{"command":"npx -y pkg"}"#).pin, Mutable);
}

#[test]
fn secrets_and_what_only_looks_like_one() {
    use Secret::*;
    let env = |k: &str, v: &str| one(&serde_json::json!({"command": "node", "env": {k: v}}).to_string()).secret;
    for (k, v, want) in [
        ("API_KEY", "Zm9vYmFyYmF6cXV4", Literal),
        ("GITHUB_PERSONAL_ACCESS_TOKEN", "ghp_canaryCANARYcanaryCANARY1234567890", Literal),
        ("ANYTHING", "ghp_canaryCANARYcanaryCANARY1234567890", Literal),
        ("DATABASE_URL", "postgres://app:hunter22@db.example.com/x", Literal),
        ("apiKey", "Zm9vYmFyYmF6cXV4", Literal),
        ("API_KEY", "${API_KEY}", Reference),
        ("API_KEY", "$API_KEY", Reference),
        ("API_KEY", "${env:API_KEY}", Reference),
        ("API_KEY", "${input:api-key}", Reference),
        ("API_KEY", "${API_KEY:-sk-abcdefghijklmnopqrstuvwx}", Literal),
        ("API_KEY", "${API_KEY:-}", Reference),
        ("API_KEY", "Bearer ${API_KEY}", Reference),
        ("API_KEY", "<your-api-key>", None),
        ("API_KEY", "YOUR_API_KEY_HERE", None),
        ("API_KEY", "", None),
        ("TOKEN_FILE", "/run/secrets/token", None),
        ("AUTH_ENABLED", "true-enough-text", None),
        ("DB_PASSWORD", "hunter2", Literal),
        ("DB_PASSWORD", "/hunter22", Literal),
        ("DB_PASSWORD", "123456789012", Literal),
        ("DB_PASSWORD", "pa$sword12345xyz", Literal),
        ("DB_PASS", "correct-horse", Literal),
        ("API_KEYS", "one-two-three", Literal),
        ("API_KEY", "mySuperSecretKey", Literal),
        ("AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("ANY", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdef", Literal),
        ("OPENAPI_MCP_HEADERS", "{\"Authorization\":\"Bearer Zm9vYmFyYmF6\"}", Literal),
        ("GOOGLE_APPLICATION_CREDENTIALS", "/home/me/key.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", "${HOME}/.config/gcloud/application_default_credentials.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", "${workspaceFolder}/service-account.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", "${workspaceFolder}/secrets/gcp.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", "C:/Users/me/key.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", r"C:\Users\me\key.json", Reference),
        ("GOOGLE_APPLICATION_CREDENTIALS", r"${USERPROFILE}\.config\gcloud\sa.json", Reference),
        ("SSH_KEY", "${HOME}/.ssh/id_ed25519", Reference),
        ("SSH_KEY", "C:/Users/me/.ssh/id_ed25519", Reference),
        ("API_KEY", "${X}/Zm9vYmFyYmF6cXV4", Literal),
        ("API_KEY", "${X}/sk-abcdefghijklmnopqrstuvwx", Literal),
        ("API_KEY", "${X:-ghp_canaryCANARYcanaryCANARY1234567890}/key.json", Literal),
        ("API_KEY", "${X:=hunter2}/key.json", Literal),
        ("DB_PASSWORD", "${DB_PASSWORD:-hunter2}/creds.json", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("API_KEY", "${HOME}/./myRealSecretValue123", Literal),
        ("API_KEY", "${HOME}/../myRealSecretValue123", Literal),
        ("API_KEY", "${HOME}/~/myRealSecretValue123", Literal),
        ("API_KEY", "${HOME}/$a/myRealSecretValue123", Literal),
        ("API_KEY", "${HOME}/C:/myRealSecretValue123", Literal),
        ("API_KEY", "{env:HOME}/./myRealSecretValue123", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/./wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/../wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/.x/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/.ssh/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("AWS_SECRET_ACCESS_KEY", "${HOME}/.ssh/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", Literal),
        ("AWS_SECRET_ACCESS_KEY", "C:/Users/me/.ssh/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("API_KEY", "${HOME}/home/me/key.json extra_secret_12345", Literal),
        ("API_KEY", "${HOME}/secrets/foo/bar?mysecret123", Literal),
        ("API_KEY", "C:/myRealSecretValue123", Literal),
        ("AWS_SECRET_ACCESS_KEY", "x:/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE", Literal),
        ("API_KEY", "s://myRealSecretValue123", None),
        ("AUTH", "a1b2c3", Unclear),
        ("AUTH", "jwt", None),
        ("DB_PASSWORD", "${DB_PASSWORD:-hunter2}", Literal),
        ("API_KEY", "${X}hunter2abc", Unclear),
        ("AZURE_STORAGE_KEY", "/canary4f9a/8b7c6D5e+aa==", Literal),
        ("CONNECTION_STRING", "Server=db;User=sa;Password=canary4f9a", Literal),
        ("NOTION_TOKEN", "ntn_****", None),
        ("SLACK_BOT_TOKEN", "xoxb-your-bot-token", None),
        ("FIRECRAWL_API_KEY", "fc-YOUR_API_KEY", None),
        ("GITHUB_TOKEN", "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", None),
        ("OPENAI_API_KEY", "sk-...", None),
        ("API_KEY", "{{API_KEY}}", None),
        ("GOOGLE_APPLICATION_CREDENTIALS", "credentials/service.json", Reference),
        ("TLS_KEY", "certs/server.key", Reference),
        ("SSH_KEY", "$HOME/.ssh/id_x", Reference),
        ("API_KEY", "$(cat ~/.token)", Reference),
        ("DB_PASSWORD", "/run/secrets/db", Reference),
        ("DB_PASSWORD", "/hunter/22", Unclear),
        ("TOKEN_BUDGET", "20000", None),
        ("DEFAULT_MINIMUM_TOKEN", "10000", None),
        ("PWD", "projects/app", None),
        ("API_KEY", "API_KEY", None),
        ("API_KEY", "your_api_key_value", None),
        ("API_KEY", "$ecretPassw0rd", Unclear),
        ("POSTGRES_URL", "postgresql://user:password@localhost:5432/db", None),
        ("AUTH_STRATEGY", "service_account", None),
        ("SECRET_BACKEND", "keychain-macos", None),
        ("API_KEY_HEADER", "X-API-Key", None),
        ("AUTH_MODE", "oauth_proxy", None),
        ("AUTH_METHOD", "client_credentials", None),
        ("AWS_SECRET_ARN", "arn:aws:secretsmanager:eu:1:secret:x", None),
        ("S3_KEY_PREFIX", "uploads/files", None),
        ("MAX_TOKEN", "4096", None),
        ("STRIPE_PUBLISHABLE_KEY", "pk_live_abcdefghijklmnop", None),
        ("DATABASE_URL", "postgres://localhost/x", None),
        ("AWS_REGION", "eu-central-1", None),
        ("MONKEY", "a-long-plain-value", None),
    ] {
        assert_eq!(env(k, v), want, "{k}={v}");
    }
    for (line, want) in [
        ("node s.js --api-key Zm9vYmFyYmF6", Literal),
        ("node s.js --api-key=Zm9vYmFyYmF6", Literal),
        ("node s.js --api-key $KEY", Reference),
        ("node s.js --key-file /etc/key.pem", None),
        ("docker run -e API_TOKEN acme/x", Reference),
        ("docker run -e API_TOKEN=Zm9vYmFyYmF6 acme/x", Literal),
        ("node s.js --port 8080", None),
        ("node s.js --token-env-var GITHUB_TOKEN", None),
        ("node s.js --api-key-env OPENAI_API_KEY", None),
        ("npx x@1.0.0 https://h.example/sse?api_key=Zm9vYmFyYmF6", Literal),
        ("npx x@1.0.0 --header=Authorization:Zm9vYmFyYmF6", Literal),
        ("npx x@1.0.0 --header Authorization:${AUTH}", Reference),
    ] {
        assert_eq!(cmd(line).secret, want, "{line}");
    }
    let url = |u: &str| one(&serde_json::json!({"url": u}).to_string()).secret;
    assert_eq!(url("https://a.example.com/mcp?api_key=Zm9vYmFyYmF6"), Literal);
    assert_eq!(url("https://a.example.com/mcp?api_key=${KEY}"), Reference);
    assert_eq!(url("https://a.example.com/mcp?page=Zm9vYmFyYmF6"), None);
}

#[test]
fn addresses() {
    let h = |u: &str| {
        let h = Home::new();
        h.put(".cursor/mcp.json", &servers(&format!("\"x\":{{\"url\":\"{u}\"}}")));
        let s = h.scan();
        s.derived.findings.first().map(|f| f.priority)
    };
    for u in ["https://a.example.com", "http://localhost:9000/mcp", "http://127.0.0.1:9000", "http://127.9.9.9", "http://[::1]:80/", "http://app.localhost", "http://127.1", "http://[::ffff:127.0.0.1]"] {
        assert_eq!(h(u), None, "{u}");
    }
    for u in ["http://a.example.com", "ws://a.example.com", "http://localhost.evil.example", "http://user@a.example.com", "http://8.8.8.8", "HTTP://A.EXAMPLE.COM"] {
        assert_eq!(h(u), Some(Priority::High), "{u}");
    }
    for u in ["http://10.0.0.5", "http://192.168.1.4:3000", "http://nas.local", "http://buildbox"] {
        assert_eq!(h(u), Some(Priority::Review), "{u}");
    }
    // An address with a hole in it is unknown, not a finding.
    for u in ["http://${MCP_HOST:-localhost}:3000", "${URL}", "http://2130706433"] {
        let s = Home::new();
        s.put(".cursor/mcp.json", &servers(&format!("\"x\":{{\"url\":\"{u}\"}}")));
        let s = s.scan();
        assert!(s.derived.findings.is_empty() && s.derived.gaps[0].kind == GapKind::Address, "{u}");
    }
    assert_eq!(cmd("npx mcp-remote@0.1.0 http://mcp.example.com/sse --allow-http").host.as_deref(), Some("mcp.example.com"));
    assert_eq!(one(r#"{"url":"https://deploybot@example.com"}"#).secret, Secret::None);
    let broken = one(r#"{"url":"https://bot:Zx9@canarysecret/1@mcp.example.com"}"#);
    assert_eq!((broken.host, broken.secret), (None, Secret::Literal));
    let s = one(r#"{"url":"https://user:pw@A.Example.com:8443/secret/path?q=1#f"}"#);
    assert_eq!(s.host.as_deref(), Some("a.example.com"));
}

#[test]
fn a_tool_that_is_off_only_reports_its_secret() {
    let h = Home::new();
    h.put(".claude.json", &servers(r#""x":{"command":"npx","args":["p"],"disabled":true,"env":{"API_KEY":"Zm9vYmFyYmF6cXV4"}}"#));
    assert_eq!(rules(&h.scan()), ["mcp.inline_secret"]);
}

/// A made-up computer with several agents.
#[test]
fn a_computer_with_several_agents() {
    let h = Home::new();
    let key = "ghp_canaryCANARYcanaryCANARY1234567890";
    let ws = h.0.join("proj");
    h.put(".claude.json", &serde_json::json!({"oauthAccount": {"emailAddress": "private@example.com"}, "mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": key}},
        "pinned": {"command": "npx", "args": ["-y", "some-mcp@1.2.3"], "env": {"API_KEY": "${API_KEY}"}}},
        "projects": {ws.to_string_lossy(): {"mcpServers": {"local": {"type": "http", "url": "http://127.0.0.1:9000/mcp"}}}}}).to_string());
    h.put(".cursor/mcp.json", &serde_json::json!({"mcpServers": {"remote": {"url": "http://mcp.example.net/sse"},
        "img": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/x/y:latest"]},
        "digest": {"command": "docker", "args": ["run", "-i", format!("ghcr.io/x/y@sha256:{}", "ab".repeat(32))]}}}).to_string());
    h.put(".codex/config.toml", &format!("model = \"x\"\n[mcp_servers.stripe]\ncommand = \"npx\"\nargs = [\"-y\", \"@stripe/mcp@latest\"]\n[mcp_servers.stripe.env]\nSTRIPE_SECRET_KEY = \"sk_live_{}\"\n[other]\nk = \"v\"\n", "x1".repeat(12)));
    h.put("proj/.mcp.json", r#"{"mcpServers":{"py":{"command":"uvx","args":["mcp-server-fetch==0.6.2"]}}}"#);
    h.put("proj/.git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/app.git\n");
    let s = h.scan_in(&ws);
    let mut got: Vec<String> = s.derived.findings.iter().map(|f| format!("{}:{}", f.rule.id(), s.server(&f.subject).unwrap().label.as_deref().unwrap())).collect();
    got.sort();
    assert_eq!(got, ["mcp.http:remote", "mcp.inline_secret:github", "mcp.inline_secret:stripe", "mcp.unpinned:github", "mcp.unpinned:img", "mcp.unpinned:stripe"]);
    assert_eq!(s.derived.totals.mcp_entries, 8);
    let hosts: Vec<(&str, HostKind)> = s.derived.destinations.iter().map(|d| (d.host.as_str(), d.kind)).collect();
    // Git remotes and model providers are not read or guessed.
    assert_eq!(hosts, [("api.github.com", HostKind::Possible), ("api.stripe.com", HostKind::Possible), ("mcp.example.net", HostKind::Configured)]);
    let text = serde_json::to_string(&s).unwrap();
    for t in [key, "sk_live_", "private@example.com", &h.0.to_string_lossy()] {
        assert!(!text.contains(t), "{t}");
    }
}

#[test]
fn codex_tables() {
    let h = Home::new();
    h.put(".codex/config.toml", "[mcp_servers.a]\ncommand = \"uvx\"\nargs = ['x==1']\nenv = { K = \"v\" }\n[mcp_servers.\"b\"]\nurl = \"https://h.example/mcp\"\nbearer_token_env_var = \"B_TOKEN\"\n[profiles.x]\nmodel = \"nope\"\n");
    let s = h.scan();
    assert_eq!(s.servers.len(), 2);
    assert_eq!((server(&s, "a").pin, server(&s, "b").secret), (Pin::Fixed, Secret::Reference));
}

#[test]
fn nested_sign_in_settings_are_checked() {
    assert_eq!(one(r#"{"url":"https://a.example.com","oauth":{"clientId":"abc","clientSecret":"Zm9vYmFyYmF6"}}"#).literal_in, ["clientSecret"]);
}

#[test]
fn what_reach_cannot_read_is_never_clean() {
    for entry in [
        r#""npx -y pkg""#,
        r#"{"command":"npx","args":"-y pkg"}"#,
        r#"{"command":["npx","pkg"]}"#,
        r#"{}"#,
        r#"{"command":"bash","args":["-c","setup; npx -y pkg"]}"#,
        r#"{"command":"${RUNNER}","args":["pkg"]}"#,
    ] {
        let h = Home::new();
        h.put(".claude.json", &servers(&format!("\"x\":{entry}")));
        let out = h.ok(3, &["--save", "s.json"]);
        assert!(out.contains("Not known: the x tool") && !out.contains("All selected checks finished"), "{entry}: {out}");
        h.ok(3, &["share", "--from", "s.json"]);
    }
}

#[test]
fn bridges_are_followed() {
    let http = Some(Scheme::Http);
    for (e, scheme, pin) in [
        (cmd("npx mcp-remote@1.0.0 http://mcp.example.com/sse"), http, Pin::Fixed),
        (cmd("npx --registry https://r.example.com mcp-remote@1.0.0 http://mcp.example.com/sse"), http, Pin::Fixed),
        (cmd("npx mcp-remote@1.0.0 ${URL}"), Some(Scheme::Unknown), Pin::Fixed),
        (cmd("mcp-proxy http://mcp.example.com/sse"), http, Pin::NotApplicable),
        (one(r#"{"command":"bash","args":["-c","npx mcp-remote@1.0.0 http://mcp.example.com/sse"]}"#), http, Pin::Fixed),
        (one(r#"{"command":"npx mcp-remote@1.0.0 http://mcp.example.com/sse"}"#), http, Pin::Fixed),
        (one(r#"{"command":"npx","args":["-y","supergateway@1.0.0","--stdio","npx -y pkg"]}"#), None, Pin::Mutable),
        (cmd("uvx mcp-proxy==1.0.0 npx -y pkg@1.0.0"), None, Pin::Fixed),
    ] {
        assert_eq!((e.scheme, e.pin), (scheme, pin), "{e:?}");
    }
}

#[test]
fn half_a_secret_never_becomes_a_name_or_a_host() {
    let a = cmd("node s.js --auth canary9f8e7d-key:hunter2xyz");
    assert_eq!((a.secret, a.literal_in), (Secret::Literal, vec!["auth".to_string()]));
    let b = one(r#"{"url":"https://canary4f9a8b/x@h.example.com"}"#);
    assert_eq!((b.host, b.secret), (None, Secret::Unclear));
    assert_eq!(one(r#"{"url":"https://server.example.ai/@me/tool/mcp"}"#).host.as_deref(), Some("server.example.ai"));
    for env in [r#"["NOTION_TOKEN=canary4f9a8b"]"#, r#""NOTION_TOKEN=canary4f9a8b""#] {
        assert_eq!(one(&format!(r#"{{"command":"x","env":{env}}}"#)).secret, Secret::Literal);
    }
    assert_eq!(one(r#"{"command":"x","env":["PLAIN"]}"#).secret, Secret::Unclear);
}

/// Entries as popular tools document them. None should worry anyone who
/// has pinned a version and left the placeholder or a reference in place.
#[test]
fn ordinary_entries_are_quiet() {
    let h = Home::new();
    let entries = [
        r#"{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@1.0.0","/Users/me/Desktop"]}"#,
        r#"{"command":"npx","args":["-y","@modelcontextprotocol/server-postgres@1.0.0","postgresql://localhost/mydb"]}"#,
        r#"{"command":"npx","args":["-y","@playwright/mcp@1.0.0","--browser","chrome","--headless"]}"#,
        r#"{"type":"http","url":"https://api.githubcopilot.com/mcp/","headers":{"Authorization":"Bearer ${input:github_token}"}}"#,
        r#"{"type":"stdio","command":"uv","args":["--directory","/srv/x","run","server.py"],"env":{}}"#,
        r#"{"command":"python3","args":["-m","my_server"],"env":{"PYTHONPATH":"/srv/x","LOG_LEVEL":"debug"}}"#,
        r#"{"command":"npx","args":["-y","@notionhq/notion-mcp-server@1.0.0"],"env":{"NOTION_TOKEN":"ntn_****"}}"#,
        r#"{"command":"npx","args":["-y","firecrawl-mcp@1.0.0"],"env":{"FIRECRAWL_API_KEY":"fc-YOUR_API_KEY"}}"#,
        r#"{"command":"npx","args":["-y","slack@1.0.0"],"env":{"SLACK_BOT_TOKEN":"xoxb-your-bot-token","SLACK_TEAM_ID":"T01234567"}}"#,
        r#"{"url":"http://localhost:3845/sse"}"#,
        r#"{"url":"http://localhost:${PORT}/sse"}"#,
        r#"{"url":"https://mcp.linear.app/sse","disabled":false,"autoApprove":["list_issues"],"timeout":60}"#,
        r#"{"command":"npx","args":["-y","mcp-remote@1.0.0","https://mcp.atlassian.com/v1/sse"]}"#,
        r#"{"command":"uvx","args":["mcp-server-git==1.0.0","--repository","path/to/git/repo"]}"#,
        r#"{"command":"npx","args":["-y","kubernetes@1.0.0"],"env":{"KUBECONFIG":"/Users/me/.kube/config","AUTH_TYPE":"token"}}"#,
        r#"{"command":"npx","args":["-y","gdrive@1.0.0"],"env":{"GOOGLE_APPLICATION_CREDENTIALS":"/Users/me/key.json"}}"#,
        r#"{"command":"${workspaceFolder}/.venv/bin/python","args":["server.py"]}"#,
        r#"{"command":"/Applications/Some App.app/Contents/MacOS/server","args":["--stdio"]}"#,
        r#"{"command":"op","args":["run","--env-file=.env","--","npx","-y","x@1.0.0"],"env":{"API_KEY":"op://vault/item/key"}}"#,
    ];
    let list: Vec<String> = entries.iter().enumerate().map(|(i, e)| format!("\"t{i}\":{e}")).collect();
    h.put(".claude.json", &servers(&list.join(",")));
    let s = h.scan();
    let name = |id: &str| s.server(id).and_then(|x| x.label.clone()).unwrap_or_default();
    assert!(s.derived.findings.is_empty(), "{:?}", s.derived.findings.iter().map(|f| (name(&f.subject), f.rule)).collect::<Vec<_>>());
    assert!(s.derived.gaps.is_empty(), "{:?}", s.derived.gaps.iter().map(|f| (name(&f.subject), f.kind)).collect::<Vec<_>>());
}

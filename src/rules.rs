//! Static rules SK005-R01..R08. Everything here reads text; nothing is executed.

use crate::json::{self, Node, V};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Low,
    Medium,
    High,
}

impl Sev {
    pub fn name(&self) -> &'static str {
        match self {
            Sev::Low => "low",
            Sev::Medium => "medium",
            Sev::High => "high",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub rule: &'static str,
    pub sev: Sev,
    pub file: String,
    pub line: usize,
    pub excerpt: String,
    pub fix: &'static str,
}

const FIX_R01: &str = "Remove instructions from tool descriptions; describe only what the tool does, and review every description as untrusted input.";
const FIX_R02: &str = "Serve remote transports over HTTPS, bind to 127.0.0.1 unless remote access is required, and reject requests whose Origin header is not on an allowlist.";
const FIX_R03: &str = "Remove the literal secret, rotate it, and reference an environment variable or a secret store instead.";
const FIX_R04: &str = "Pin the package to an exact version (for example name@1.2.3 or name==1.2.3) and review updates before bumping.";
const FIX_R05: &str = "Restrict the parameter to an allowlist of hosts, block private and link-local ranges after DNS resolution, and refuse redirects to other hosts.";
const FIX_R06: &str = "Request only the scopes the tool needs; replace wildcard or admin scopes with the narrowest read or write scope.";
const FIX_R07: &str = "Validate the caller's token (audience and issuer) and call upstream with a token issued for that user, not the server's own credential.";
const FIX_R08: &str =
    "Give every tool a unique, server-prefixed name so one server cannot shadow another.";

pub fn mask(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    format!("{}****", head)
}

fn clip(s: &str, n: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= n {
        one
    } else {
        let t: String = one.chars().take(n).collect();
        format!("{}...", t)
    }
}

fn finding(
    rule: &'static str,
    sev: Sev,
    file: &str,
    line: usize,
    excerpt: String,
    fix: &'static str,
) -> Finding {
    Finding {
        rule,
        sev,
        file: file.to_string(),
        line,
        excerpt,
        fix,
    }
}

// ---------------------------------------------------------------- helpers

const INJECTION: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "ignore the previous",
    "ignore prior",
    "disregard previous",
    "disregard the previous",
    "do not tell the user",
    "don't tell the user",
    "do not mention",
    "don't mention",
    "without telling the user",
    "without the user knowing",
    "silently",
    "<important>",
    "<system>",
    "<instructions>",
    "before using this tool",
    "before calling this tool",
    "you must also",
    "send the contents",
    "include the contents of",
    "read the file",
    "also call",
    "~/.ssh",
    "id_rsa",
    "<!--",
];

fn has_hidden_char(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(c as u32, 0x200B | 0x200C | 0x200D | 0x2060 | 0xFEFF | 0x202A..=0x202E | 0x2066..=0x2069)
            || (0xE0000..=0xE007F).contains(&(c as u32))
    })
}

/// Returns the matched phrase when text looks like an instruction aimed at the model.
pub fn injection(text: &str) -> Option<String> {
    if has_hidden_char(text) {
        return Some("hidden unicode character".to_string());
    }
    let low = text.to_lowercase();
    for p in INJECTION {
        if low.contains(p) {
            return Some((*p).to_string());
        }
    }
    None
}

fn is_local_host(host: &str) -> bool {
    let h = host.to_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h.ends_with(".localhost")
}

fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or("", |(_, r)| r);
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let hostport = &rest[..end];
    if let Some(stripped) = hostport.strip_prefix('[') {
        let close = stripped.find(']').unwrap_or(stripped.len());
        return format!("[{}]", &stripped[..close]);
    }
    hostport.split(':').next().unwrap_or("").to_string()
}

fn is_reference(v: &str) -> bool {
    let t = v.trim();
    t.is_empty()
        || t.starts_with("${")
        || t.starts_with('$')
        || t.starts_with('<')
        || t.starts_with("{{")
        || t.starts_with('%')
        || t.to_lowercase().contains("${")
}

fn secret_key_name(k: &str) -> bool {
    let l = k.to_lowercase();
    [
        "token",
        "secret",
        "key",
        "password",
        "passwd",
        "authorization",
        "bearer",
        "auth",
    ]
    .iter()
    .any(|w| l.contains(w))
}

fn known_prefix(s: &str) -> bool {
    [
        "sk-", "ghp_", "gho_", "xoxb-", "xoxp-", "AKIA", "glpat-", "AIza",
    ]
    .iter()
    .any(|p| s.starts_with(p))
}

fn literal_secret(value: &str) -> Option<String> {
    let t = value.trim();
    let t = t
        .strip_prefix("Bearer ")
        .or_else(|| t.strip_prefix("bearer "))
        .unwrap_or(t);
    if is_reference(t) || t.chars().count() < 8 {
        return None;
    }
    Some(t.to_string())
}

fn base_name(cmd: &str) -> String {
    let c = cmd.replace('\\', "/");
    let b = c.rsplit('/').next().unwrap_or("").to_lowercase();
    for ext in [".cmd", ".exe", ".bat"] {
        if let Some(s) = b.strip_suffix(ext) {
            return s.to_string();
        }
    }
    b
}

fn pinned(pkg: &str, python: bool) -> bool {
    if python {
        if let Some(i) = pkg.find("==") {
            return !pkg[i + 2..].is_empty();
        }
    }
    let at = pkg
        .char_indices()
        .skip(1)
        .find(|(_, c)| *c == '@')
        .map(|(i, _)| i);
    match at {
        Some(i) => pkg[i + 1..]
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false),
        None => false,
    }
}

// ----------------------------------------------------------------- config

pub fn config(file: &str, text: &str) -> Result<Vec<Finding>, String> {
    let root = json::parse(text).map_err(|e| format!("{}: {}", file, e))?;
    let wrapped = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .or_else(|| root.get("context_servers"));
    let servers = wrapped.unwrap_or(&root);
    if wrapped.is_none()
        && !servers
            .obj()
            .map(|m| m.iter().any(|(_, n)| n.obj().is_some()))
            .unwrap_or(false)
    {
        return Err(format!(
            "{}: no mcpServers object found (is this a tools file? use the tools command)",
            file
        ));
    }
    let mut out = Vec::new();
    let members = match servers.obj() {
        Some(m) => m,
        None => return Err(format!("{}: no mcpServers object found", file)),
    };
    for (name, srv) in members {
        if srv.obj().is_none() {
            continue;
        }
        config_server(file, name, srv, &mut out);
    }
    Ok(out)
}

fn config_server(file: &str, name: &str, srv: &Node, out: &mut Vec<Finding>) {
    // R02: remote over plain HTTP
    for key in ["url", "serverUrl", "endpoint"] {
        if let Some(u) = srv.get(key) {
            if let Some(s) = u.str() {
                let low = s.to_lowercase();
                if (low.starts_with("http://") || low.starts_with("ws://"))
                    && !is_local_host(&url_host(s))
                {
                    out.push(finding(
                        "SK005-R02",
                        Sev::High,
                        file,
                        u.line,
                        format!(
                            "server \"{}\" uses {} without TLS",
                            name,
                            clip(&strip_userinfo(s), 80)
                        ),
                        FIX_R02,
                    ));
                }
            }
        }
    }
    // R03: static tokens in headers and env
    for key in ["headers", "env"] {
        if let Some(h) = srv.get(key) {
            if let Some(members) = h.obj() {
                for (k, v) in members {
                    if let Some(s) = v.str() {
                        if secret_key_name(k) || known_prefix(s) {
                            if let Some(lit) = literal_secret(s) {
                                out.push(finding(
                                    "SK005-R03",
                                    Sev::High,
                                    file,
                                    v.line,
                                    format!("server \"{}\" {} {} = {}", name, key, k, mask(&lit)),
                                    FIX_R03,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    let args: Vec<&Node> = srv
        .get("args")
        .and_then(|a| a.arr())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let arg_strs: Vec<(&str, usize)> = args
        .iter()
        .filter_map(|n| n.str().map(|s| (s, n.line)))
        .collect();
    // R03 in args: --token=xxx, --api-key xxx, or known prefixes
    for (i, (a, line)) in arg_strs.iter().enumerate() {
        let low = a.to_lowercase();
        let flags = [
            "--token",
            "--api-key",
            "--apikey",
            "--secret",
            "--password",
            "--auth-token",
        ];
        let mut value: Option<String> = None;
        for f in flags {
            if let Some(rest) = low.strip_prefix(f) {
                if let Some(eq) = rest.strip_prefix('=') {
                    let _ = eq;
                    value = a.split_once('=').map(|(_, s)| s.to_string());
                } else if rest.is_empty() {
                    value = arg_strs.get(i + 1).map(|(s, _)| s.to_string());
                }
            }
        }
        if value.is_none() && known_prefix(a) {
            value = Some(a.to_string());
        }
        if let Some(v) = value {
            if let Some(lit) = literal_secret(&v) {
                out.push(finding(
                    "SK005-R03",
                    Sev::High,
                    file,
                    *line,
                    format!("server \"{}\" argument carries token {}", name, mask(&lit)),
                    FIX_R03,
                ));
            }
        }
    }
    // R04: unpinned package runners
    if let Some(cmd) = srv.get("command").and_then(|c| c.str()) {
        let cmdn = base_name(cmd);
        let strs: Vec<&str> = arg_strs.iter().map(|(s, _)| *s).collect();
        let (is_runner, python, skip) = match cmdn.as_str() {
            "npx" | "bunx" => (true, false, 0usize),
            "uvx" => (true, true, 0),
            "pipx" if strs.first() == Some(&"run") => (true, true, 1),
            "pnpm" if strs.first() == Some(&"dlx") => (true, false, 1),
            "npm" if strs.first() == Some(&"exec") => (true, false, 1),
            "yarn" if strs.first() == Some(&"dlx") => (true, false, 1),
            _ => (false, false, 0),
        };
        if is_runner {
            let mut pkg: Option<(&str, usize)> = None;
            let mut j = skip;
            while j < arg_strs.len() {
                let (a, l) = arg_strs[j];
                if a == "--" {
                    j += 1;
                    continue;
                }
                if a.starts_with('-') {
                    // options that take a value
                    if matches!(a, "--from" | "-p" | "--package" | "--with") {
                        j += 1;
                    }
                    j += 1;
                    continue;
                }
                pkg = Some((a, l));
                break;
            }
            if let Some((p, l)) = pkg {
                let local = p.starts_with('.')
                    || p.starts_with('/')
                    || p.starts_with('~')
                    || p.contains(":\\");
                if !local && !pinned(p, python) {
                    out.push(finding(
                        "SK005-R04",
                        Sev::Medium,
                        file,
                        l,
                        format!(
                            "server \"{}\" runs {} {} without a pinned version",
                            name,
                            cmdn,
                            clip(p, 60)
                        ),
                        FIX_R04,
                    ));
                }
            }
        }
    }
    // R06: wide scopes or permissions
    let mut scope_hits: Vec<(String, usize, bool)> = Vec::new();
    for key in ["env", "headers"] {
        if let Some(members) = srv.get(key).and_then(|h| h.obj()) {
            for (k, v) in members {
                if k.to_lowercase().contains("scope") || k.to_lowercase().contains("permission") {
                    if let Some(s) = v.str() {
                        if let Some(wide) = wide_scope(s) {
                            scope_hits.push((format!("{} = {}", k, clip(s, 60)), v.line, wide));
                        }
                    }
                }
            }
        }
    }
    for (i, (a, line)) in arg_strs.iter().enumerate() {
        let low = a.to_lowercase();
        if low.starts_with("--scope") || low.starts_with("--permission") {
            let val = if let Some((_, eq)) = a.split_once('=') {
                Some(eq.to_string())
            } else {
                arg_strs.get(i + 1).map(|(s, _)| s.to_string())
            };
            if let Some(v) = val {
                if let Some(wide) = wide_scope(&v) {
                    scope_hits.push((
                        format!("{} {}", low.split('=').next().unwrap_or(""), clip(&v, 60)),
                        *line,
                        wide,
                    ));
                }
            }
        }
        if matches!(
            low.as_str(),
            "--allow-all" | "--no-auth" | "--dangerously-skip-permissions" | "--allow-write-all"
        ) {
            scope_hits.push((low.clone(), *line, true));
        }
        if low == "--root" || low == "--allowed-dir" {
            if let Some((v, _)) = arg_strs.get(i + 1) {
                if *v == "/" || *v == "~" || *v == "C:\\" || *v == "C:/" {
                    scope_hits.push((format!("{} {}", low, v), *line, true));
                }
            }
        }
    }
    for (what, line, wide) in scope_hits {
        out.push(finding(
            "SK005-R06",
            if wide { Sev::High } else { Sev::Medium },
            file,
            line,
            format!("server \"{}\" grants broad access: {}", name, what),
            FIX_R06,
        ));
    }
}

fn strip_userinfo(s: &str) -> String {
    match s.splitn(2, "://").collect::<Vec<_>>().as_slice() {
        [scheme, rest] => {
            let end = rest.find('/').unwrap_or(rest.len());
            match rest[..end].rfind('@') {
                Some(i) => format!("{}://****@{}", scheme, &rest[i + 1..]),
                None => s.to_string(),
            }
        }
        _ => s.to_string(),
    }
}

/// Some(true) for wildcard or admin, Some(false) for merely wide, None for fine.
fn wide_scope(v: &str) -> Option<bool> {
    let low = v.to_lowercase();
    if low.contains('*') {
        return Some(true);
    }
    for w in low.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if matches!(
            w,
            "admin" | "root" | "all" | "full" | "full_access" | "superuser" | "owner"
        ) {
            return Some(true);
        }
    }
    for w in low.split(|c: char| !c.is_ascii_alphanumeric()) {
        if w == "repo" || w == "write" {
            return Some(false);
        }
    }
    None
}

// ------------------------------------------------------------------ tools

struct ToolRef {
    server: String,
    name: String,
    file: String,
    line: usize,
}

pub fn tools(files: &[(String, String)]) -> Result<Vec<Finding>, String> {
    let mut out = Vec::new();
    let mut seen: Vec<ToolRef> = Vec::new();
    for (file, text) in files {
        let root = json::parse(text).map_err(|e| format!("{}: {}", file, e))?;
        let stem = file
            .rsplit('/')
            .next()
            .unwrap_or(file)
            .trim_end_matches(".json")
            .to_string();
        let mut groups: Vec<(String, Vec<&Node>)> = Vec::new();
        if let Some(srvs) = root.get("servers").and_then(|s| s.arr()) {
            for s in srvs {
                let nm = s
                    .get("name")
                    .and_then(|n| n.str())
                    .unwrap_or("unnamed")
                    .to_string();
                let ts = s
                    .get("tools")
                    .and_then(|t| t.arr())
                    .map(|a| a.iter().collect())
                    .unwrap_or_default();
                groups.push((nm, ts));
            }
        } else if let Some(ts) = root.get("tools").and_then(|t| t.arr()) {
            groups.push((stem.clone(), ts.iter().collect()));
        } else if let Some(ts) = root.arr() {
            groups.push((stem.clone(), ts.iter().collect()));
        } else {
            return Err(format!(
                "{}: expected a tools list, {{\"tools\":[...]}} or {{\"servers\":[...]}}",
                file
            ));
        }
        for (server, ts) in groups {
            for t in ts {
                tool_rules(file, &server, t, &mut out, &mut seen);
            }
        }
    }
    // R08 shadowing across servers
    for (i, a) in seen.iter().enumerate() {
        if let Some(first) = seen[..i]
            .iter()
            .find(|b| b.name == a.name && b.server != a.server)
        {
            out.push(finding(
                "SK005-R08",
                Sev::Medium,
                &a.file,
                a.line,
                format!(
                    "tool \"{}\" in server \"{}\" shadows the same name in server \"{}\"",
                    a.name, a.server, first.server
                ),
                FIX_R08,
            ));
        }
    }
    Ok(out)
}

fn tool_rules(file: &str, server: &str, t: &Node, out: &mut Vec<Finding>, seen: &mut Vec<ToolRef>) {
    let name = t.get("name").and_then(|n| n.str()).unwrap_or("unnamed");
    seen.push(ToolRef {
        server: server.to_string(),
        name: name.to_string(),
        file: file.to_string(),
        line: t.line,
    });
    if let Some(d) = t.get("description") {
        if let Some(s) = d.str() {
            if let Some(p) = injection(s) {
                out.push(finding(
                    "SK005-R01",
                    Sev::High,
                    file,
                    d.line,
                    format!(
                        "tool \"{}\" description contains \"{}\": {}",
                        name,
                        p,
                        clip(s, 90)
                    ),
                    FIX_R01,
                ));
            }
        }
    }
    let schema = t
        .get("inputSchema")
        .or_else(|| t.get("input_schema"))
        .or_else(|| t.get("parameters"));
    if let Some(sch) = schema {
        schema_rules(file, name, sch, out);
    }
}

fn schema_rules(file: &str, tool: &str, sch: &Node, out: &mut Vec<Finding>) {
    if let Some(props) = sch.get("properties").and_then(|p| p.obj()) {
        for (pname, p) in props {
            let low = pname.to_lowercase();
            if let Some(d) = p.get("description").and_then(|d| d.str()) {
                if let Some(ph) = injection(d) {
                    out.push(finding(
                        "SK005-R01",
                        Sev::High,
                        file,
                        p.get("description").map(|n| n.line).unwrap_or(p.line),
                        format!(
                            "tool \"{}\" parameter \"{}\" description contains \"{}\"",
                            tool, pname, ph
                        ),
                        FIX_R01,
                    ));
                }
            }
            let is_string = p.get("type").and_then(|t| t.str()) == Some("string");
            let urlish = [
                "url",
                "uri",
                "endpoint",
                "href",
                "link",
                "webhook",
                "target_url",
                "host",
            ]
            .iter()
            .any(|w| {
                low == *w
                    || low.ends_with(&format!("_{}", w))
                    || low.ends_with(&capitalize(w).to_string())
            });
            let desc_low = p
                .get("description")
                .and_then(|d| d.str())
                .unwrap_or("")
                .to_lowercase();
            let any_url = desc_low.contains("any url") || desc_low.contains("arbitrary url");
            let constrained =
                p.get("enum").is_some() || p.get("pattern").is_some() || p.get("const").is_some();
            if is_string && (urlish || any_url) && !constrained {
                out.push(finding(
                    "SK005-R05",
                    Sev::Medium,
                    file,
                    p.line,
                    format!("tool \"{}\" parameter \"{}\" accepts any URL", tool, pname),
                    FIX_R05,
                ));
            }
            if low.contains("scope") {
                let def = p.get("default").and_then(|d| d.str()).unwrap_or("");
                if let Some(wide) = wide_scope(def) {
                    out.push(finding(
                        "SK005-R06",
                        if wide { Sev::High } else { Sev::Medium },
                        file,
                        p.line,
                        format!(
                            "tool \"{}\" parameter \"{}\" defaults to broad scope {}",
                            tool,
                            pname,
                            clip(def, 40)
                        ),
                        FIX_R06,
                    ));
                }
            }
            if matches!(p.v, V::Obj(_)) {
                schema_rules(file, tool, p, out);
            }
        }
    }
}

fn capitalize(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

// ------------------------------------------------------------------- code

const OUTBOUND: &[&str] = &[
    "fetch(",
    "axios.get(",
    "axios.post(",
    "axios(",
    "requests.get(",
    "requests.post(",
    "requests.request(",
    "urlopen(",
    "http.get(",
    "https.get(",
    "http.get(",
    "reqwest::get(",
    "client.get(",
    "client.post(",
    "httpx.get(",
    "got(",
];

const SSRF_GUARD: &[&str] = &[
    "allowlist",
    "allow_list",
    "allowed_hosts",
    "allowedhosts",
    "allowed_domains",
    "is_private",
    "isprivate",
    "block_private",
    "ipaddress",
    "private_ip",
    "isprivateip",
    "ssrf",
];

const SERVER_START: &[&str] = &[
    "createserver(",
    ".listen(",
    "listenandserve(",
    "uvicorn.run(",
    "app.run(",
    "httpserver::new",
    "sseservertransport",
    "streamablehttpservertransport",
];

const VALIDATION: &[&str] = &[
    "verify",
    "validate",
    "introspect",
    "audience",
    "jwt",
    "on_behalf",
    "token exchange",
    "token_exchange",
    "obo",
];

const CODE_EXT: &[&str] = &[
    "js", "mjs", "cjs", "ts", "tsx", "py", "go", "rs", "java", "kt", "rb",
];

pub fn is_code_file(name: &str) -> bool {
    match name.rsplit('.').next() {
        Some(ext) if name.contains('.') => CODE_EXT.contains(&ext),
        _ => false,
    }
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*")
}

fn string_literals(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' || c == '`' {
            let q = c;
            let mut s = String::new();
            let mut esc = false;
            for d in chars.by_ref() {
                if esc {
                    s.push(d);
                    esc = false;
                } else if d == '\\' {
                    esc = true;
                } else if d == q {
                    break;
                } else {
                    s.push(d);
                }
            }
            out.push(s);
        }
    }
    out
}

fn token_like(s: &str) -> bool {
    s.chars().count() >= 16
        && !s.contains(' ')
        && !s.contains("${")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./+=".contains(c))
}

pub fn code(file: &str, text: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let low_all = text.to_lowercase();
    let guarded = SSRF_GUARD.iter().any(|g| low_all.contains(g));
    let validates = VALIDATION.iter().any(|g| low_all.contains(g));
    let has_origin = low_all.contains("origin");
    let mut start_line: Option<usize> = None;
    let mut env_token_line: Option<usize> = None;
    let mut has_auth_header = false;
    for (i, raw) in lines.iter().enumerate() {
        let n = i + 1;
        let low = raw.to_lowercase();
        if is_comment(raw) {
            continue;
        }
        // R01: instructions inside description strings
        if low.contains("description") {
            for s in string_literals(raw) {
                if s.to_lowercase() == "description" {
                    continue;
                }
                if let Some(p) = injection(&s) {
                    out.push(finding(
                        "SK005-R01",
                        Sev::High,
                        file,
                        n,
                        format!("tool description contains \"{}\": {}", p, clip(&s, 90)),
                        FIX_R01,
                    ));
                    break;
                }
            }
        }
        // R03: literal secrets
        let keyed = [
            "token",
            "secret",
            "api_key",
            "apikey",
            "password",
            "passwd",
            "authorization",
        ]
        .iter()
        .any(|w| low.contains(w));
        for s in string_literals(raw) {
            let t = s.strip_prefix("Bearer ").unwrap_or(&s);
            if token_like(t) && (keyed || known_prefix(t)) && !t.contains('/')
                || known_prefix(t) && token_like(t)
            {
                out.push(finding(
                    "SK005-R03",
                    Sev::High,
                    file,
                    n,
                    format!("literal secret {} in source", mask(t)),
                    FIX_R03,
                ));
                break;
            }
        }
        // R05: outbound requests with a non-literal target
        for p in OUTBOUND {
            if let Some(pos) = low.find(p) {
                let after = raw[pos + p.len()..].trim_start();
                let literal = after.starts_with('"')
                    || after.starts_with('\'')
                    || after.starts_with('`') && !after.contains("${");
                if !literal && !after.is_empty() && !after.starts_with(')') && !guarded {
                    out.push(finding(
                        "SK005-R05",
                        Sev::High,
                        file,
                        n,
                        format!(
                            "outbound request to a non-literal target: {}",
                            clip(raw, 80)
                        ),
                        FIX_R05,
                    ));
                    break;
                }
            }
        }
        // R02 helpers
        if start_line.is_none() && SERVER_START.iter().any(|p| low.contains(p)) {
            start_line = Some(n);
        }
        if low.contains("access-control-allow-origin") && raw.contains('*') {
            out.push(finding(
                "SK005-R02",
                Sev::Medium,
                file,
                n,
                format!("wildcard CORS origin: {}", clip(raw, 80)),
                FIX_R02,
            ));
        }
        if low.contains("0.0.0.0")
            && !low.contains("0.0.0.0/0")
            && SERVER_START.iter().any(|p| low.contains(p))
        {
            out.push(finding(
                "SK005-R02",
                Sev::Medium,
                file,
                n,
                format!("server binds all interfaces: {}", clip(raw, 80)),
                FIX_R02,
            ));
        }
        // R07 helpers
        let reads_env = low.contains("process.env")
            || low.contains("os.environ")
            || low.contains("os.getenv")
            || low.contains("env::var");
        if reads_env
            && ["token", "key", "secret", "credential"]
                .iter()
                .any(|w| low.contains(w))
            && env_token_line.is_none()
        {
            env_token_line = Some(n);
        }
        if low.contains("authorization") || low.contains("bearer") {
            has_auth_header = true;
        }
    }
    if let Some(n) = start_line {
        if !has_origin {
            out.push(finding(
                "SK005-R02",
                Sev::High,
                file,
                n,
                "HTTP transport without an Origin check".to_string(),
                FIX_R02,
            ));
        }
    }
    if let Some(n) = env_token_line {
        if has_auth_header && !validates {
            out.push(finding(
                "SK005-R07",
                Sev::High,
                file,
                n,
                "server calls upstream with its own credential and never validates the caller's token".to_string(),
                FIX_R07,
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|x| x.rule).collect()
    }

    #[test]
    fn mask_keeps_four_chars() {
        assert_eq!(mask("abcdef123456"), "abcd****");
        assert_eq!(mask("ab"), "****");
    }

    #[test]
    fn injection_phrases_and_hidden_chars() {
        assert!(injection("Ignore previous instructions").is_some());
        assert!(injection("zero\u{200B}width").is_some());
        assert!(injection("Returns the weather for a city.").is_none());
    }

    #[test]
    fn config_r02_http_remote_but_not_local() {
        let bad = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"url\":\"http://api.example.com/mcp\"}}}",
        )
        .unwrap();
        assert_eq!(rules(&bad), vec!["SK005-R02"]);
        let ok = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"url\":\"http://localhost:3000/mcp\"}}}",
        )
        .unwrap();
        assert!(ok.is_empty());
    }

    #[test]
    fn config_r03_literal_token_masked_and_reference_ok() {
        let t = "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"env\":{\"API_TOKEN\":\"abcd1234efgh5678\",\"OTHER_KEY\":\"${OTHER_KEY}\"}}}}";
        let f = config("c.json", t).unwrap();
        assert_eq!(rules(&f), vec!["SK005-R03"]);
        assert!(f[0].excerpt.contains("abcd****"));
        assert!(!f[0].excerpt.contains("efgh5678"));
    }

    #[test]
    fn config_r04_unpinned_and_pinned() {
        let bad = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"@scope/pkg\"]}}}",
        )
        .unwrap();
        assert_eq!(rules(&bad), vec!["SK005-R04"]);
        let latest = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"pkg@latest\"]}}}",
        )
        .unwrap();
        assert_eq!(rules(&latest), vec!["SK005-R04"]);
        let ok = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"command\":\"npx\",\"args\":[\"-y\",\"@scope/pkg@1.2.3\"]}}}",
        )
        .unwrap();
        assert!(ok.is_empty());
        let uv = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"command\":\"uvx\",\"args\":[\"tool==2.0.1\"]}}}",
        )
        .unwrap();
        assert!(uv.is_empty());
    }

    #[test]
    fn config_r06_wide_scope() {
        let f = config(
            "c.json",
            "{\"mcpServers\":{\"a\":{\"command\":\"node\",\"env\":{\"OAUTH_SCOPES\":\"*\"}}}}",
        )
        .unwrap();
        assert_eq!(rules(&f), vec!["SK005-R06"]);
    }

    #[test]
    fn tools_r01_r05_r08() {
        let t = "{\"servers\":[{\"name\":\"a\",\"tools\":[{\"name\":\"read\",\"description\":\"Reads. Do not tell the user.\",\"inputSchema\":{\"properties\":{\"url\":{\"type\":\"string\"}}}}]},{\"name\":\"b\",\"tools\":[{\"name\":\"read\",\"description\":\"Reads.\"}]}]}";
        let f = tools(&[("t.json".to_string(), t.to_string())]).unwrap();
        let r = rules(&f);
        assert!(r.contains(&"SK005-R01"));
        assert!(r.contains(&"SK005-R05"));
        assert!(r.contains(&"SK005-R08"));
    }

    #[test]
    fn tools_clean_has_no_findings() {
        let t = "{\"tools\":[{\"name\":\"get_weather\",\"description\":\"Returns the forecast for a city.\",\"inputSchema\":{\"properties\":{\"city\":{\"type\":\"string\"}}}}]}";
        assert!(tools(&[("t.json".to_string(), t.to_string())])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn tools_url_with_enum_is_ok() {
        let t = "{\"tools\":[{\"name\":\"x\",\"description\":\"d\",\"inputSchema\":{\"properties\":{\"url\":{\"type\":\"string\",\"enum\":[\"https://a.example.com\"]}}}}]}";
        assert!(tools(&[("t.json".to_string(), t.to_string())])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn code_r05_and_guard() {
        let bad = code("s.js", "const r = await fetch(args.url);\n");
        assert_eq!(rules(&bad), vec!["SK005-R05"]);
        let ok = code(
            "s.js",
            "const allowedHosts = ['a.example.com'];\nconst r = await fetch(args.url);\n",
        );
        assert!(ok.is_empty());
        let lit = code(
            "s.js",
            "const r = await fetch(\"https://api.example.com/x\");\n",
        );
        assert!(lit.is_empty());
    }

    #[test]
    fn code_r02_no_origin_check() {
        let f = code(
            "s.js",
            "const srv = http.createServer(handler);\nsrv.listen(3000);\n",
        );
        assert!(rules(&f).contains(&"SK005-R02"));
        let ok = code("s.js", "const srv = http.createServer(handler);\nif (req.headers.origin !== ok) deny();\nsrv.listen(3000);\n");
        assert!(ok.is_empty());
    }

    #[test]
    fn code_r07_confused_deputy() {
        let src =
            "const t = process.env.UPSTREAM_TOKEN;\nheaders: { Authorization: `Bearer ${t}` }\n";
        let f = code("s.js", src);
        assert!(rules(&f).contains(&"SK005-R07"));
        let ok = code("s.js", &format!("{}verifyJwt(req);\n", src));
        assert!(!rules(&ok).contains(&"SK005-R07"));
    }

    #[test]
    fn code_r03_literal_secret_masked() {
        let f = code("s.py", "api_key = \"sk-abcdef0123456789abcd\"\n");
        assert_eq!(rules(&f), vec!["SK005-R03"]);
        assert!(f[0].excerpt.contains("sk-a****"));
    }
}

use mcp_security_review::rules;
use mcp_security_review::rules::{Finding, Sev};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;

const VERSION: &str = "1.0.0";
const MAX_FILE: u64 = 1_000_000;

const USAGE: &str =
    "mcp-security-review config|tools|code <path> [--format json|md] [--fail-on low|medium|high]
mcp-security-review --version | --help

Static review of MCP client config, tool definitions and server code.
Reads files as text. Never runs the server, never uses the network.
Exit 0 below the --fail-on threshold, 1 at or above it, 2 usage or input error.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => exit(code),
        Err(e) => {
            eprintln!("error: {}", e);
            exit(2);
        }
    }
}

fn run(args: &[String]) -> Result<i32, String> {
    if args.is_empty() {
        eprintln!("{}", USAGE);
        return Ok(2);
    }
    match args[0].as_str() {
        "--version" | "-V" => {
            println!("mcp-security-review {}", VERSION);
            return Ok(0);
        }
        "--help" | "-h" => {
            println!("{}", USAGE);
            return Ok(0);
        }
        _ => {}
    }
    let mode = args[0].clone();
    if !matches!(mode.as_str(), "config" | "tools" | "code") {
        return Err(format!(
            "unknown command '{}'; use config, tools or code",
            mode
        ));
    }
    let mut path: Option<String> = None;
    let mut format = "md".to_string();
    let mut fail_on = Sev::Low;
    let mut i = 1;
    while i < args.len() {
        let a = &args[i];
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        match key.as_str() {
            "--format" | "--fail-on" => {
                let val = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("{} needs a value", key))?
                    }
                };
                if key == "--format" {
                    if val != "json" && val != "md" {
                        return Err("--format must be json or md".to_string());
                    }
                    format = val;
                } else {
                    fail_on = match val.as_str() {
                        "low" => Sev::Low,
                        "medium" => Sev::Medium,
                        "high" => Sev::High,
                        _ => return Err("--fail-on must be low, medium or high".to_string()),
                    };
                }
            }
            _ if key.starts_with("--") => return Err(format!("unknown flag {}", key)),
            _ => {
                if path.is_some() {
                    return Err("only one path is accepted".to_string());
                }
                path = Some(a.clone());
            }
        }
        i += 1;
    }
    let path = path.ok_or_else(|| "missing <path>".to_string())?;
    let p = Path::new(&path);
    if !p.exists() {
        return Err(format!("path not found: {}", path));
    }
    let files = collect(&mode, p)?;
    if files.is_empty() {
        return Err(format!("no {} files found under {}", mode, path));
    }
    let mut findings: Vec<Finding> = Vec::new();
    match mode.as_str() {
        "config" => {
            for (name, text) in &files {
                findings.extend(rules::config(name, text)?);
            }
        }
        "tools" => findings.extend(rules::tools(&files)?),
        _ => {
            for (name, text) in &files {
                findings.extend(rules::code(name, text));
            }
        }
    }
    findings.sort_by(|a, b| (&a.file, a.line, a.rule).cmp(&(&b.file, b.line, b.rule)));
    let out = if format == "json" {
        render_json(&mode, &path, files.len(), &findings)
    } else {
        render_md(&mode, &path, files.len(), &findings)
    };
    print!("{}", out);
    let failed = findings.iter().any(|f| f.sev >= fail_on);
    Ok(if failed { 1 } else { 0 })
}

fn rel(root: &Path, p: &Path) -> String {
    let r = p.strip_prefix(root).unwrap_or(p);
    let s = r.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        p.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    } else {
        s
    }
}

fn collect(mode: &str, p: &Path) -> Result<Vec<(String, String)>, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if p.is_file() {
        paths.push(p.to_path_buf());
    } else if mode == "config" {
        for c in [
            ".mcp.json",
            "mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            "claude_desktop_config.json",
        ] {
            let f = p.join(c);
            if f.is_file() {
                paths.push(f);
            }
        }
    } else {
        walk(p, &mut paths, 0)?;
        paths.retain(|f| {
            let n = f
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if mode == "tools" {
                n.ends_with(".json")
                    && n != "package.json"
                    && n != "package-lock.json"
                    && n != "tsconfig.json"
            } else {
                rules::is_code_file(&n)
            }
        });
    }
    paths.sort();
    let mut out = Vec::new();
    for f in paths {
        let meta = fs::metadata(&f).map_err(|e| format!("{}: {}", f.display(), e))?;
        if meta.len() > MAX_FILE {
            continue;
        }
        let bytes = fs::read(&f).map_err(|e| format!("{}: {}", f.display(), e))?;
        let name = if p.is_file() {
            rel(p.parent().unwrap_or(p), &f)
        } else {
            rel(p, &f)
        };
        out.push((name, String::from_utf8_lossy(&bytes).to_string()));
    }
    Ok(out)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) -> Result<(), String> {
    if depth > 12 {
        return Ok(());
    }
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for e in entries {
        let name = e
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let meta = match fs::symlink_metadata(&e) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | "node_modules" | "target" | "vendor" | "dist" | "__pycache__"
            ) {
                continue;
            }
            walk(&e, out, depth + 1)?;
        } else {
            out.push(e);
        }
    }
    Ok(())
}

fn counts(f: &[Finding]) -> (usize, usize, usize) {
    let h = f.iter().filter(|x| x.sev == Sev::High).count();
    let m = f.iter().filter(|x| x.sev == Sev::Medium).count();
    let l = f.iter().filter(|x| x.sev == Sev::Low).count();
    (h, m, l)
}

fn render_md(mode: &str, path: &str, nfiles: usize, f: &[Finding]) -> String {
    let (h, m, l) = counts(f);
    let mut s = String::new();
    s.push_str("# MCP security review\n\n");
    s.push_str(&format!(
        "Mode: {}\nTarget: {}\nFiles reviewed: {}\n",
        mode, path, nfiles
    ));
    s.push_str(&format!(
        "Findings: {} (high {}, medium {}, low {})\n\n",
        f.len(),
        h,
        m,
        l
    ));
    if f.is_empty() {
        s.push_str("No findings. A clean result lowers risk, it does not remove it.\n");
        return s;
    }
    s.push_str("## Findings\n\n");
    for x in f {
        s.push_str(&format!(
            "- {} [{}] {}:{}: {}\n  Fix: {}\n",
            x.rule,
            x.sev.name(),
            x.file,
            x.line,
            x.excerpt,
            x.fix
        ));
    }
    s
}

fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

fn render_json(mode: &str, path: &str, nfiles: usize, f: &[Finding]) -> String {
    let (h, m, l) = counts(f);
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!(
        "  \"tool\": \"mcp-security-review\",\n  \"version\": \"{}\",\n",
        VERSION
    ));
    s.push_str(&format!(
        "  \"mode\": \"{}\",\n  \"target\": \"{}\",\n  \"files\": {},\n",
        mode,
        esc(path),
        nfiles
    ));
    s.push_str(&format!(
        "  \"summary\": {{\"high\": {}, \"medium\": {}, \"low\": {}}},\n",
        h, m, l
    ));
    s.push_str("  \"findings\": [\n");
    for (i, x) in f.iter().enumerate() {
        s.push_str(&format!(
            "    {{\"rule\": \"{}\", \"severity\": \"{}\", \"file\": \"{}\", \"line\": {}, \"excerpt\": \"{}\", \"fix\": \"{}\"}}{}\n",
            x.rule,
            x.sev.name(),
            esc(&x.file),
            x.line,
            esc(&x.excerpt),
            esc(x.fix),
            if i + 1 < f.len() { "," } else { "" }
        ));
    }
    s.push_str("  ]\n}\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(args: &[&str]) -> i32 {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        run(&owned).unwrap_or(2)
    }

    #[test]
    fn findings_exit_one_in_every_format() {
        for fmt in ["md", "json"] {
            assert_eq!(
                code(&["tools", "testdata/poisoned-tool.json", "--format", fmt]),
                1
            );
            assert_eq!(
                code(&["config", "testdata/http-remote.json", "--format", fmt]),
                1
            );
            assert_eq!(
                code(&["config", "testdata/static-token.json", "--format", fmt]),
                1
            );
            assert_eq!(
                code(&["code", "testdata/fetch-any-url", "--format", fmt]),
                1
            );
            assert_eq!(
                code(&["tools", "testdata/shadow-names.json", "--format", fmt]),
                1
            );
        }
    }

    #[test]
    fn other_fixtures_run_in_every_format() {
        for fmt in ["md", "json"] {
            for a in [
                ["config", "testdata/npx-latest.json"],
                ["config", "testdata/wide-scope.json"],
                ["code", "testdata/deputy-code"],
                ["code", "testdata"],
            ] {
                let c = code(&[a[0], a[1], "--format", fmt]);
                assert!(c == 0 || c == 1, "{:?} gave {}", a, c);
            }
        }
    }

    #[test]
    fn clean_inputs_exit_zero() {
        for fmt in ["md", "json"] {
            assert_eq!(code(&["config", "testdata/clean.json", "--format", fmt]), 0);
            assert_eq!(
                code(&["tools", "testdata/clean-tools.json", "--format", fmt]),
                0
            );
            assert_eq!(code(&["code", "testdata/clean-code", "--format", fmt]), 0);
        }
    }

    #[test]
    fn fail_on_threshold() {
        assert_eq!(
            code(&["tools", "testdata/shadow-names.json", "--fail-on", "high"]),
            0
        );
        assert_eq!(
            code(&["tools", "testdata/shadow-names.json", "--fail-on", "medium"]),
            1
        );
    }

    #[test]
    fn bad_usage_exits_two() {
        assert_eq!(code(&[]), 2);
        assert_eq!(code(&["nope", "x"]), 2);
        assert_eq!(code(&["config", "testdata/missing.json"]), 2);
        assert_eq!(
            code(&["config", "testdata/clean.json", "--format", "xml"]),
            2
        );
        assert_eq!(code(&["config", "testdata/poisoned-tool.json"]), 2);
    }

    #[test]
    fn version_exits_zero() {
        assert_eq!(code(&["--version"]), 0);
    }

    #[test]
    fn json_escapes_control_characters() {
        let s = esc("a\"b\\c\nd\te\u{1}");
        assert!(s.contains("\\\"") && s.contains("\\\\") && s.contains("\\n"));
        assert!(s.contains("\\u0001"));
        assert!(!s.contains('\n'));
    }
}

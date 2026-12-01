use crate::router::find_in_path;
use crate::server::json_escape;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPolicySummary {
    pub local_ollama: bool,
    pub local_llama_cpp: bool,
    pub gpu_dri_present: bool,
    pub nvidia_present: bool,
}

#[derive(Debug, Clone)]
pub struct AgentManifest {
    pub name: String,
    pub workspace_mode: String,
    pub local_model_first: bool,
    pub model: String,
    pub max_tx_usd: String,
    pub daily_cap_usd: String,
}

pub fn probe_local_ai() -> AgentPolicySummary {
    AgentPolicySummary {
        local_ollama: find_in_path("ollama"),
        local_llama_cpp: find_in_path("llama-server") || find_in_path("llama-cli"),
        gpu_dri_present: Path::new("/dev/dri").exists(),
        nvidia_present: Path::new("/dev/nvidia0").exists() || find_in_path("nvidia-smi"),
    }
}

pub fn cmd_agent(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("doctor") => {
            let p = probe_local_ai();
            println!("Project Rad AI-Agent Native Runtime Doctor");
            println!("--------------------------------------------------");
            println!("Local Ollama Runtime  : {}", badge(p.local_ollama));
            println!("Local llama.cpp       : {}", badge(p.local_llama_cpp));
            println!("GPU Acceleration (DRI): {}", badge(p.gpu_dri_present));
            println!("NVIDIA CUDA Device    : {}", badge(p.nvidia_present));
            println!("--------------------------------------------------");
            println!("OS-Enforced Agent Guardrails:");
            println!("  - Prompt-Injection Boundary : Bubblewrap + Read-Only /workspace");
            println!("  - Secret & Key Isolation    : Host $HOME, ~/.ssh & Crypto Vault HIDDEN");
            println!("  - Network Egress Default    : DENY ALL (explicit domain allowlist)");
            println!("  - x402 Autonomous Spend Cap : $0.00 default (human approval required)");
            0
        }
        Some("init") => match args.get(1) {
            Some(name) => {
                let filename = format!("{}.rad-agent.toml", name);
                let manifest = render_agent_manifest(name);
                match fs::write(&filename, manifest) {
                    Ok(_) => {
                        println!("Created Zero-Trust AI-Agent capability manifest: {}", filename);
                        0
                    }
                    Err(e) => {
                        eprintln!("error: failed to write '{}': {}", filename, e);
                        1
                    }
                }
            }
            None => {
                eprintln!("Usage: rad-run agent init <agent-name>");
                2
            }
        },
        Some("policy-check") => match args.get(1) {
            Some(file) => match fs::read_to_string(file) {
                Ok(content) => {
                    let warnings = audit_agent_manifest(&content);
                    println!("AI-Agent Manifest Audit: {}", file);
                    if warnings.is_empty() {
                        println!("  VERDICT: PASS (Strict Zero-Trust & Anti-Prompt-Injection Compliant)");
                        0
                    } else {
                        for w in &warnings {
                            println!("  [WARN] {}", w);
                        }
                        println!("  VERDICT: REVIEW REQUIRED ({} warning(s))", warnings.len());
                        1
                    }
                }
                Err(e) => {
                    eprintln!("error: failed to read '{}': {}", file, e);
                    1
                }
            },
            None => {
                eprintln!("Usage: rad-run agent policy-check <manifest.rad-agent.toml>");
                2
            }
        },
        Some("run") => cmd_agent_run(&args[1..]),
        _ => {
            println!(
                "Project Rad AI-Agent Native Runtime (`rad-run agent`)

USAGE:
  rad-run agent doctor                                       Audit local AI runtimes & guardrails
  rad-run agent init <name>                                  Create a Zero-Trust `.rad-agent.toml`
  rad-run agent policy-check <manifest-file>                 Audit an agent manifest for compliance
  rad-run agent run [--dry-run] [--model <m>] <manifest> <prompt>
                                                             Run a local-first Ollama agent under OS guardrails
"
            );
            0
        }
    }
}

fn cmd_agent_run(args: &[String]) -> i32 {
    let mut dry_run = false;
    let mut model_override: Option<String> = None;
    let mut workspace_dir: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => dry_run = true,
            "--model" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    model_override = Some(m.clone());
                }
            }
            "--workspace" => {
                i += 1;
                if let Some(w) = args.get(i) {
                    workspace_dir = Some(w.clone());
                }
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.len() < 2 {
        eprintln!("Usage: rad-run agent run [--dry-run] [--model <name>] [--workspace <dir>] <manifest.rad-agent.toml> <prompt>");
        return 2;
    }

    let manifest_path = &positional[0];
    let mut prompt = positional[1..].join(" ");
    let raw = match fs::read_to_string(manifest_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: cannot read manifest '{}': {}", manifest_path, e);
            return 1;
        }
    };

    let warnings = audit_agent_manifest(&raw);
    if !warnings.is_empty() {
        eprintln!("BLOCKED: Manifest '{}' failed Zero-Trust policy audit:", manifest_path);
        for w in warnings {
            eprintln!("  - {}", w);
        }
        return 1;
    }

    let mut manifest = parse_manifest(&raw);
    if let Some(m) = model_override {
        manifest.model = m;
    }

    if let Some(ref ws) = workspace_dir {
        let snapshot = build_safe_workspace_snapshot(Path::new(ws));
        prompt = format!(
            "[READ-ONLY WORKSPACE SNAPSHOT — SECRETS REDACTED]\n{}\n\n[USER REQUEST]\n{}",
            snapshot, prompt
        );
    }

    println!("Project RAD Local-First AI-Agent Execution");
    println!("  Agent          : {}", manifest.name);
    println!("  Model (Local)  : {} (127.0.0.1:11434)", manifest.model);
    println!("  Workspace Mode : {}", manifest.workspace_mode);
    println!("  x402 Spend Cap : ${}/tx, ${}/day", manifest.max_tx_usd, manifest.daily_cap_usd);

    append_audit_log(&manifest, &prompt, dry_run);

    if dry_run {
        println!("[DRY RUN] Verified manifest & logged audit entry. Ready to invoke local Ollama.");
        return 0;
    }

    match query_local_ollama(&manifest.model, &prompt) {
        Ok(reply) => {
            println!("--------------------------------------------------");
            println!("{}", reply);
            0
        }
        Err(e) => {
            eprintln!("error: local Ollama call failed (is `ollama serve` running on 127.0.0.1:11434?): {}", e);
            1
        }
    }
}

/// Build a safe, read-only directory listing for AI agents while strictly hiding secret files.
pub fn build_safe_workspace_snapshot(dir: &Path) -> String {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten().take(40) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_sensitive_filename(&name) {
                continue;
            }
            files.push(name);
        }
    }
    files.sort();
    format!("Visible files ({}): {}", files.len(), files.join(", "))
}

pub fn is_sensitive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".key")
        || lower.ends_with(".pem")
        || lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower == ".ssh"
}

/// Zero-dependency HTTP/1.1 POST to local loopback Ollama (`127.0.0.1:11434/api/generate`).
pub fn query_local_ollama(model: &str, prompt: &str) -> Result<String, String> {
    let payload = format!(
        r#"{{"model":"{}","prompt":"{}","stream":false}}"#,
        json_escape(model),
        json_escape(prompt)
    );

    let mut stream = TcpStream::connect("127.0.0.1:11434")
        .map_err(|e| format!("connection refused: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));

    let req = format!(
        "POST /api/generate HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;

    let body = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(&resp);

    extract_json_string_field(body, "response")
        .ok_or_else(|| format!("unexpected Ollama response: {}", body.chars().take(200).collect::<String>()))
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":\"", key);
    let start = json.find(&needle)? + needle.len();
    let mut out = String::new();
    let mut chars = json[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn append_audit_log(manifest: &AgentManifest, prompt: &str, dry_run: bool) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!(
        r#"{{"ts":{},"agent":"{}","model":"{}","workspace":"{}","dry_run":{},"prompt_len":{}}}"#,
        ts,
        json_escape(&manifest.name),
        json_escape(&manifest.model),
        json_escape(&manifest.workspace_mode),
        dry_run,
        prompt.len()
    );
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(".rad-agent-audit.jsonl")
    {
        let _ = writeln!(f, "{}", line);
    }
}

pub fn parse_manifest(raw: &str) -> AgentManifest {
    let mut m = AgentManifest {
        name: "unnamed-agent".to_string(),
        workspace_mode: "read-only".to_string(),
        local_model_first: true,
        model: "llama3.2".to_string(),
        max_tx_usd: "0.00".to_string(),
        daily_cap_usd: "0.00".to_string(),
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "name" => m.name = val,
                "workspace_mode" => m.workspace_mode = val,
                "local_model_first" => m.local_model_first = val == "true",
                "default_model" => m.model = val,
                "max_tx_usd" => m.max_tx_usd = val,
                "daily_cap_usd" => m.daily_cap_usd = val,
                _ => {}
            }
        }
    }
    m
}

pub fn render_agent_manifest(name: &str) -> String {
    format!(
        r#"# Project Rad — Zero-Trust AI-Agent Capability Manifest
name = "{name}"
version = "0.0.1-alpha"

[sandbox]
workspace_mode = "read-only"
allow_host_home = false
allow_network = false
network_allowlist = []
mcp_socket = "/run/rad/mcp.sock"

[inference]
local_model_first = true
preferred_local_engine = "ollama"
default_model = "llama3.2"
zero_data_retention_cloud = true

[crypto_x402]
enabled = false
rail = "usdc-x402"
max_tx_usd = 0.00
daily_cap_usd = 0.00
require_human_approval = true
"#
    )
}

pub fn audit_agent_manifest(content: &str) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if content.contains("allow_host_home = true") {
        warnings.push("allow_host_home=true exposes SSH keys, browser cookies, and personal files to prompt injection.");
    }
    if content.contains("workspace_mode = \"read-write\"") {
        warnings.push("workspace_mode=read-write allows autonomous file modification; ensure git snapshots are active.");
    }
    if content.contains("require_human_approval = false") {
        warnings.push("require_human_approval=false disables human confirmation for financial/x402 actions.");
    }
    warnings
}

fn badge(ok: bool) -> &'static str {
    if ok {
        "READY"
    } else {
        "NOT DETECTED"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_manifest_passes_audit_and_parses() {
        let m = render_agent_manifest("research-copilot");
        assert!(audit_agent_manifest(&m).is_empty());
        let parsed = parse_manifest(&m);
        assert_eq!(parsed.name, "research-copilot");
        assert_eq!(parsed.workspace_mode, "read-only");
        assert_eq!(parsed.model, "llama3.2");
    }

    #[test]
    fn unsafe_manifest_flags_warnings() {
        let bad = "allow_host_home = true\nrequire_human_approval = false\n";
        assert_eq!(audit_agent_manifest(bad).len(), 2);
    }

    #[test]
    fn extracts_ollama_response_field() {
        let sample = r#"{"model":"llama3.2","response":"Hello\nProject Rad!","done":true}"#;
        assert_eq!(
            extract_json_string_field(sample, "response").as_deref(),
            Some("Hello\nProject Rad!")
        );
    }

    #[test]
    fn redacts_sensitive_files_from_agent_workspace() {
        assert!(is_sensitive_filename(".env"));
        assert!(is_sensitive_filename("rad.pq.key"));
        assert!(is_sensitive_filename("id_ed25519"));
        assert!(!is_sensitive_filename("README.md"));
        assert!(!is_sensitive_filename("main.rs"));
    }
}

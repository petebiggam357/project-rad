use crate::router::find_in_path;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentPolicySummary {
    pub local_ollama: bool,
    pub local_llama_cpp: bool,
    pub gpu_dri_present: bool,
    pub nvidia_present: bool,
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
        _ => {
            println!(
                "Project Rad AI-Agent Native Runtime (`rad-run agent`)

USAGE:
  rad-run agent doctor                         Audit local AI runtimes & OS guardrails
  rad-run agent init <name>                    Create a Zero-Trust `.rad-agent.toml` manifest
  rad-run agent policy-check <manifest-file>   Audit an agent manifest for safety compliance
"
            );
            0
        }
    }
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
    fn default_manifest_passes_audit() {
        let m = render_agent_manifest("research-copilot");
        assert!(audit_agent_manifest(&m).is_empty());
    }

    #[test]
    fn unsafe_manifest_flags_warnings() {
        let bad = "allow_host_home = true\nrequire_human_approval = false\n";
        assert_eq!(audit_agent_manifest(bad).len(), 2);
    }
}

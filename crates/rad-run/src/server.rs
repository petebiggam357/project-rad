use crate::agent::{build_safe_workspace_snapshot, probe_local_ai, query_local_ollama};
use crate::compat::recommend_profile;
use crate::crypto::{default_ledger_path, evaluate_x402_payment, verify_and_sum_ledger, X402Decision};
use crate::inspector::{host_arch, inspect_file};
use crate::landlock::probe_kernel_security;
use crate::router::{backend_available, find_in_path, plan_execution};
use crate::vault::{create_encrypted_vault, default_vault_path, export_encrypted_backup, unlock_encrypted_vault};
use rad_pq::wots::random_seed_32;
use rad_pq::{sha256_file, to_hex, verify_file_hybrid};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;

/// Launch a loopback-only (`127.0.0.1`) Zero-Trust Control Center HTTP/JSON server
/// with a per-session 256-bit CSRF token so only the local UI can invoke API actions.
pub fn serve_ui(port: u16) -> i32 {
    let token = random_seed_32()
        .map(|b| to_hex(&b))
        .unwrap_or_else(|_| "rad-fallback-session".to_string());

    let addr = format!("127.0.0.1:{}", port);
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: failed to bind loopback server on {}: {}", addr, e);
            return 1;
        }
    };

    println!("============================================================");
    println!("  Project Rad Control Center Server (v{})", env!("CARGO_PKG_VERSION"));
    println!("  URL   : http://{}", addr);
    println!("  Scope : Loopback-only (127.0.0.1) + 256-bit CSRF token");
    println!("  Press Ctrl+C to stop.");
    println!("============================================================");

    for stream in listener.incoming().flatten() {
        handle_connection(stream, &token);
    }
    0
}

fn handle_connection(mut stream: TcpStream, session_token: &str) {
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }

    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let path = parts[1];

    let mut auth_token = String::new();
    for line in &mut lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("x-rad-token") {
                auth_token = v.trim().to_string();
            }
        }
    }

    let body = req
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim())
        .unwrap_or("");

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            serve_html_with_token(&mut stream, "ui/index.html", session_token);
        }
        ("GET", "/wallet") | ("GET", "/wallet.html") => {
            serve_html_with_token(&mut stream, "ui/wallet.html", session_token);
        }
        ("GET", "/security") | ("GET", "/security.html") => {
            serve_html_with_token(&mut stream, "ui/security.html", session_token);
        }
        ("GET", "/api/vault-status") => {
            let vp = default_vault_path();
            let exists = vp.exists();
            let (spent_cents, _, count) = verify_and_sum_ledger(&default_ledger_path()).unwrap_or((0, String::new(), 0));
            let json = format!(
                r#"{{"exists":{},"path":"{}","cipher":"AES-256-CBC + PBKDF2-SHA256 (600k iters) + SHA-256 MAC","x402_spent_cents":{},"x402_entries":{}}}"#,
                exists,
                json_escape(&vp.display().to_string()),
                spent_cents,
                count
            );
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/vault-create") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let vp = default_vault_path();
            let json = match create_encrypted_vault(&vp, body.trim()) {
                Ok(v) => format_vault_json(&v),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/vault-unlock") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let vp = default_vault_path();
            let json = match unlock_encrypted_vault(&vp, body.trim()) {
                Ok(v) => format_vault_json(&v),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/vault-backup") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let vp = default_vault_path();
            let json = match export_encrypted_backup(&vp) {
                Ok((bak, sha)) => format!(
                    r#"{{"ok":true,"backup_path":"{}","sha256":"{}"}}"#,
                    json_escape(&bak.display().to_string()),
                    sha
                ),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/security-suite") => {
            let ksec = probe_kernel_security();
            let json = format!(
                r#"{{"landlock":{},"lsm":"{}","seccomp":{},"bwrap":{},"clamav":{},"clamtk":{},"opensnitch":{},"keepassxc":{},"rkhunter":{},"bleachbit":{},"wireguard":{},"tor":{}}}"#,
                ksec.landlock_enabled,
                json_escape(&ksec.apparmor_or_selinux),
                ksec.seccomp_supported,
                find_in_path("bwrap"),
                find_in_path("clamscan"),
                find_in_path("clamtk"),
                find_in_path("opensnitch-ui") || find_in_path("opensnitchd"),
                find_in_path("keepassxc"),
                find_in_path("rkhunter"),
                find_in_path("bleachbit"),
                find_in_path("wg"),
                find_in_path("tor")
            );
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/doctor") => {
            let json = build_doctor_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/extensions") => {
            let json = build_extensions_json(Path::new("os-builder/dist"));
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/agent-crypto") => {
            let ai = probe_local_ai();
            let tpm = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
            let hid = Path::new("/dev/hidraw0").exists();
            let json = format!(
                r#"{{"local_ollama":{},"local_llama_cpp":{},"gpu_dri":{},"nvidia":{},"tpm2":{},"usb_hw_signer":{},"x402_guard":true}}"#,
                ai.local_ollama, ai.local_llama_cpp, ai.gpu_dri_present, ai.nvidia_present, tpm, hid
            );
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/verify-ext") => {
            if auth_token != session_token {
                send_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    r#"{"error":"invalid or missing X-Rad-Token"}"#,
                );
                return;
            }
            let file_name = body.trim();
            if file_name.is_empty() || file_name.contains("..") || file_name.contains('/') {
                send_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"invalid extension filename"}"#,
                );
                return;
            }
            let ext_path = Path::new("os-builder/dist").join(file_name);
            let key_dir = Path::new("os-builder/dist/keys");
            let json = match verify_file_hybrid(key_dir, &ext_path) {
                Ok(r) => {
                    let roothash = fs::read_to_string(format!("{}.verity.roothash", ext_path.display()))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    format!(
                        r#"{{"valid":{},"sha256":"{}","sha256_ok":{},"pq_alg":"{}","pq_ok":{},"classical_alg":"{}","classical_ok":{},"verity_root":"{}"}}"#,
                        r.is_valid(),
                        json_escape(&r.file_sha256_hex),
                        r.sha256_ok,
                        json_escape(&r.pq_alg),
                        r.pq_ok,
                        json_escape(&r.classical_alg),
                        r.classical_ok.unwrap_or(false),
                        json_escape(&roothash)
                    )
                }
                Err(e) => format!(r#"{{"valid":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/agent-ask") => {
            if auth_token != session_token {
                send_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    r#"{"error":"invalid or missing X-Rad-Token"}"#,
                );
                return;
            }
            let mut b_lines = body.lines();
            let model = b_lines.next().unwrap_or("llama3.2").trim();
            let prompt: String = b_lines.collect::<Vec<&str>>().join("\n");
            let snapshot = build_safe_workspace_snapshot(Path::new("."));
            let full_prompt = format!(
                "[READ-ONLY WORKSPACE SNAPSHOT — SECRETS REDACTED]\n{}\n\n[USER REQUEST]\n{}",
                snapshot,
                prompt.trim()
            );
            let json = match query_local_ollama(if model.is_empty() { "llama3.2" } else { model }, &full_prompt) {
                Ok(reply) => format!(r#"{{"ok":true,"reply":"{}"}}"#, json_escape(&reply)),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/x402-sim") => {
            if auth_token != session_token {
                send_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    r#"{"error":"invalid or missing X-Rad-Token"}"#,
                );
                return;
            }
            let parts: Vec<&str> = body.split('|').collect();
            let amount = parts.first().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0);
            let tx_cap = parts.get(1).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(50);
            let daily_cap = parts.get(2).and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(500);
            let allowlisted = parts.get(3).map(|s| s.trim() == "true").unwrap_or(false);
            let json = match evaluate_x402_payment(amount, tx_cap, daily_cap, 0, allowlisted) {
                X402Decision::AllowAuto => {
                    r#"{"decision":"ALLOW_AUTO","reason":"Within autonomous micro-cap on allowlisted rail."}"#.to_string()
                }
                X402Decision::RequireHumanApproval(r) => format!(
                    r#"{{"decision":"REQUIRE_HUMAN_APPROVAL","reason":"{}"}}"#,
                    json_escape(r)
                ),
                X402Decision::Deny(r) => format!(
                    r#"{{"decision":"DENY","reason":"{}"}}"#,
                    json_escape(r)
                ),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/inspect-path") => {
            if auth_token != session_token {
                send_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json",
                    r#"{"error":"invalid or missing X-Rad-Token"}"#,
                );
                return;
            }
            let target = Path::new(body.trim());
            let json = match (inspect_file(target), sha256_file(target)) {
                (Ok(info), Ok(hash)) => {
                    let fname = target.file_name().and_then(|s| s.to_str()).unwrap_or("target");
                    let plan = plan_execution(&info, &format!("/app/{}", fname), &[]);
                    let prof = recommend_profile(&info.format, fname);
                    format!(
                        r#"{{"file":"{}","size":{},"sha256":"{}","format":"{}","arch":"{}","runner":"{}","extension":"{}","backend_ready":{},"profile":"{}","security_note":"{}"}}"#,
                        json_escape(body.trim()),
                        info.file_size,
                        to_hex(&hash),
                        json_escape(&info.format.to_string()),
                        json_escape(&info.arch.to_string()),
                        json_escape(&plan.runner_label),
                        json_escape(plan.required_extension.unwrap_or("Core Only")),
                        backend_available(&plan),
                        json_escape(prof.label),
                        json_escape(prof.security_note)
                    )
                }
                _ => r#"{"error":"failed to inspect target path"}"#.to_string(),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        _ => {
            send_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"error":"not found"}"#,
            );
        }
    }
}

fn serve_html_with_token(stream: &mut TcpStream, path: &str, session_token: &str) {
    let html = fs::read_to_string(path).unwrap_or_else(|_| {
        format!("<h1>Project RAD UI page '{}' not found</h1>", path)
    });
    let injected = html.replace(
        "</head>",
        &format!(
            "<script>window.__RAD_TOKEN__ = \"{}\";</script></head>",
            session_token
        ),
    );
    send_response(stream, "200 OK", "text/html; charset=utf-8", &injected);
}

fn format_vault_json(v: &crate::vault::VaultUnlocked) -> String {
    let accs: Vec<String> = v
        .accounts
        .iter()
        .map(|a| {
            format!(
                r#"{{"chain":"{}","symbol":"{}","address":"{}","path":"{}"}}"#,
                json_escape(a.chain),
                json_escape(a.symbol),
                json_escape(&a.address),
                json_escape(a.derivation_path)
            )
        })
        .collect();
    format!(
        r#"{{"ok":true,"vault_id":"{}","cipher":"{}","accounts":[{}]}}"#,
        json_escape(&v.vault_id),
        json_escape(v.cipher),
        accs.join(",")
    )
}

fn build_doctor_json() -> String {
    format!(
        r#"{{"version":"{}","host_arch":"{}","bwrap":{},"wine":{},"darling":{},"seven_zip":{},"android":{},"ios":{},"xcpu":{},"qemu":{},"squashfs":{},"veritysetup":{}}}"#,
        env!("CARGO_PKG_VERSION"),
        json_escape(&host_arch().to_string()),
        find_in_path("bwrap"),
        find_in_path("wine"),
        find_in_path("darling"),
        find_in_path("7z"),
        find_in_path("waydroid") || find_in_path("android-translation-layer"),
        find_in_path("touchHLE") || find_in_path("darling"),
        find_in_path("box64") || find_in_path("FEXInterpreter"),
        find_in_path("qemu-system-x86_64") || find_in_path("qemu-system-aarch64"),
        find_in_path("mksquashfs"),
        find_in_path("veritysetup") || Path::new("/usr/sbin/veritysetup").exists()
    )
}

fn build_extensions_json(dir: &Path) -> String {
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rad-ext") {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                let size_kb = entry.metadata().map(|m| m.len() / 1024).unwrap_or(0);
                let has_sig = Path::new(&format!("{}.radsig", p.display())).exists();
                let verity_root = fs::read_to_string(format!("{}.verity.roothash", p.display()))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                items.push(format!(
                    r#"{{"name":"{}","size_kb":{},"has_pq_sig":{},"verity_root":"{}"}}"#,
                    json_escape(name),
                    size_kb,
                    has_sig,
                    json_escape(&verity_root)
                ));
            }
        }
    }
    format!(r#"{{"extensions":[{}]}}"#, items.join(","))
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_json_strings_safely() {
        assert_eq!(json_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    #[test]
    fn builds_valid_doctor_json() {
        let j = build_doctor_json();
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"host_arch\""));
    }
}

use crate::agent::{build_safe_workspace_snapshot, probe_local_ai, query_local_ollama};
use crate::compat::recommend_profile;
use crate::crypto::{default_ledger_path, evaluate_x402_payment, verify_and_sum_ledger, X402Decision};
use crate::encryption_proof::{
    format_audit_json, format_verification_json, run_system_encryption_audit,
    verify_vault_with_passphrase,
};
use crate::inspector::{host_arch, inspect_file};
use crate::landlock::probe_kernel_security;
use crate::router::{backend_available, find_in_path, plan_execution};
use crate::vault::{
    create_encrypted_vault, default_vault_path, detect_hardware_signers, export_encrypted_backup,
    import_encrypted_vault, sign_payload_with_vault, unlock_encrypted_vault,
};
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
    let raw_path = parts[1];
    let (route, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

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

    match (method, route) {
        ("GET", "/") | ("GET", "/index.html") => {
            serve_html_with_token(&mut stream, "ui/index.html", session_token);
        }
        ("GET", "/wallet") | ("GET", "/wallet.html") => {
            serve_html_with_token(&mut stream, "ui/wallet.html", session_token);
        }
        ("GET", "/security") | ("GET", "/security.html") => {
            serve_html_with_token(&mut stream, "ui/security.html", session_token);
        }
        ("GET", "/gameroom") | ("GET", "/gameroom.html") => {
            serve_html_with_token(&mut stream, "ui/gameroom.html", session_token);
        }
        ("GET", "/solitaire") | ("GET", "/solitaire.html") => {
            serve_html_with_token(&mut stream, "ui/solitaire.html", session_token);
        }
        ("GET", "/gate") | ("GET", "/gate.html") => {
            serve_html_with_token(&mut stream, "ui/gate.html", session_token);
        }
        ("POST", "/api/gate-inspect") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = gate_inspect_file_json(body.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/gate-run") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let parts: Vec<&str> = body.splitn(4, '|').collect();
            let allow_net = parts.first().map(|s| s.trim() == "1").unwrap_or(false);
            let persistent = parts.get(1).map(|s| s.trim() == "1").unwrap_or(false);
            let ro_ws = parts.get(2).map(|s| s.trim() == "1").unwrap_or(true);
            let file_path = parts.get(3).map(|s| s.trim()).unwrap_or("");
            let json = gate_launch_sandbox(file_path, allow_net, persistent, ro_ws);
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/vault-sign") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let parts: Vec<&str> = body.splitn(3, '|').collect();
            let sym = parts.first().map(|s| s.trim()).unwrap_or("");
            let pass = parts.get(1).copied().unwrap_or("");
            let payload = parts.get(2).copied().unwrap_or("");
            let vp = default_vault_path();
            let json = match sign_payload_with_vault(&vp, pass, sym, payload) {
                Ok(proof) => format!(
                    r#"{{"ok":true,"symbol":"{}","address":"{}","pubkey_hex":"{}","algorithm":"{}","payload_sha256":"{}","signature_hex":"{}"}}"#,
                    json_escape(&proof.symbol),
                    json_escape(&proof.address),
                    json_escape(&proof.pubkey_hex),
                    json_escape(&proof.algorithm),
                    json_escape(&proof.payload_sha256),
                    json_escape(&proof.signature_hex)
                ),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/hw-signers") => {
            let devs = detect_hardware_signers();
            let items: Vec<String> = devs
                .iter()
                .map(|d| {
                    format!(
                        r#"{{"vendor":"{}","product":"{}","hidraw":"{}"}}"#,
                        json_escape(&d.vendor),
                        json_escape(&d.product),
                        json_escape(&d.hidraw)
                    )
                })
                .collect();
            let json = format!(r#"{{"count":{},"devices":[{}]}}"#, devs.len(), items.join(","));
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/clipboard-wipe") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let secs: u64 = body.trim().parse().unwrap_or(30).clamp(10, 120);
            let secs_s = secs.to_string();
            let _ = std::process::Command::new("sh")
                .args([
                    "-c",
                    r#"sleep "$1"; if command -v wl-copy >/dev/null 2>&1; then wl-copy --clear 2>/dev/null || true; elif command -v xclip >/dev/null 2>&1; then printf '' | xclip -selection clipboard 2>/dev/null || true; fi; command -v notify-send >/dev/null 2>&1 && notify-send "RAD Privacy" "Clipboard auto-cleared after ${1}s""#,
                    "_",
                    &secs_s,
                ])
                .spawn();
            let json = format!(r#"{{"ok":true,"seconds":{}}}"#, secs);
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/security-ai-analyze") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = run_ai_security_analysis();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/launch-flowamp") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = launch_flowamp();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/settings") | ("GET", "/settings.html") => {
            serve_html_with_token(&mut stream, "ui/settings.html", session_token);
        }
        ("GET", "/bbs") | ("GET", "/bbs.html") => {
            serve_html_with_token(&mut stream, "ui/bbs.html", session_token);
        }
        ("POST", "/api/bbs-dial") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let parts: Vec<&str> = body.split('|').collect();
            let raw_name = parts.first().map(|s| s.trim()).unwrap_or("Retro BBS");
            let host = parts.get(1).map(|s| s.trim()).unwrap_or("");
            let port = parts.get(2).map(|s| s.trim()).unwrap_or("23");
            let proto = parts.get(3).map(|s| s.trim()).unwrap_or("telnet");
            let safe_name = sanitize_bbs_name(raw_name);
            let json = match is_valid_bbs_target(host, port, proto) {
                Ok(port_num) => launch_bbs_terminal(&safe_name, host, port_num, proto),
                Err(err) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&err)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/gameroom-bg.jpg") => {
            serve_asset_binary(&mut stream, "ui/gameroom-bg.jpg", "image/jpeg");
        }
        ("GET", "/wallet-atm-bg.jpg") => {
            serve_asset_binary(&mut stream, "ui/wallet-atm-bg.jpg", "image/jpeg");
        }
        ("GET", "/wallpapers/synthwave-grid.jpg") => {
            serve_asset_binary(&mut stream, "ui/wallpapers/synthwave-grid.jpg", "image/jpeg");
        }
        ("GET", "/wallpapers/arcade-stars.jpg") => {
            serve_asset_binary(&mut stream, "ui/wallpapers/arcade-stars.jpg", "image/jpeg");
        }
        ("GET", "/wallpapers/pixel-gold.jpg") => {
            serve_asset_binary(&mut stream, "ui/wallpapers/pixel-gold.jpg", "image/jpeg");
        }
        ("GET", "/api/desktop-settings") => {
            let json = desktop_settings_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/desktop-settings/wallpaper") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = apply_desktop_wallpaper(body.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/desktop-settings/display") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let (mode, scale) = body.split_once('|').unwrap_or((body.trim(), "1"));
            let json = apply_desktop_display(mode.trim(), scale.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/desktop-settings/sleep") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let (screen_min, system_min) = body.split_once('|').unwrap_or((body.trim(), "0"));
            let json = apply_desktop_sleep(screen_min.trim(), system_min.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/desktop-settings/power") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = apply_desktop_power(body.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/favicon.ico") => {
            const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#050811"/><polygon points="32,8 56,32 32,56 8,32" fill="none" stroke="#22d3ee" stroke-width="5"/><polygon points="32,18 46,32 32,46 18,32" fill="#e879f9"/></svg>"##;
            send_binary(&mut stream, "200 OK", "image/svg+xml", FAVICON_SVG.as_bytes());
        }
        ("GET", "/api/roms") => {
            let json = build_roms_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/rom-file") => {
            let raw_rom = query_param(query, "path").unwrap_or_default();
            let decoded = url_decode(&raw_rom);
            if let Some(bytes) = read_allowed_rom(&decoded) {
                send_binary(&mut stream, "200 OK", "application/octet-stream", &bytes);
            } else {
                send_response(&mut stream, "403 Forbidden", "text/plain", "ROM not in configured scan folders");
            }
        }
        ("GET", "/crt-player") => {
            let core = query_param(query, "core").unwrap_or_else(|| "nes".to_string());
            let rom_enc = query_param(query, "rom").unwrap_or_default();
            let safe_core: String = core.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let html = format!(
                r##"<!DOCTYPE html><html><head><meta charset="utf-8"><style>html,body,#game{{margin:0;padding:0;width:100%;height:100%;background:#020617;overflow:hidden;}}</style></head><body><div id="game"></div><script>
EJS_player = "#game";
EJS_core = "{}";
EJS_gameUrl = "/api/rom-file?path={}";
EJS_pathtodata = "https://cdn.emulatorjs.org/stable/data/";
EJS_startOnLoaded = true;
EJS_color = "#22d3ee";
</script><script src="https://cdn.emulatorjs.org/stable/data/loader.js"></script></body></html>"##,
                safe_core, rom_enc
            );
            send_response(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
        }
        ("POST", "/api/rom-folders/add") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let dir_str = expand_tilde(body.trim());
            let dir_path = Path::new(&dir_str);
            if !dir_path.is_dir() {
                let err = format!(r#"{{"ok":false,"error":"Folder not found: {}"}}"#, json_escape(&dir_str));
                send_response(&mut stream, "200 OK", "application/json", &err);
                return;
            }
            let _ = add_rom_folder(&dir_str);
            let json = build_roms_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/rom-folders/remove") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let _ = remove_rom_folder(body.trim());
            let json = build_roms_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/rom-folders/pick") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let picked = pick_folder_dialog();
            match picked {
                Some(dir_str) if Path::new(&dir_str).is_dir() => {
                    let _ = add_rom_folder(&dir_str);
                    let json = build_roms_json();
                    send_response(&mut stream, "200 OK", "application/json", &json);
                }
                _ => {
                    send_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        r#"{"ok":false,"picker_cancelled":true,"error":"No folder selected (or native file dialog unavailable — type a folder path instead)."}"#,
                    );
                }
            }
        }
        ("POST", "/api/wallet-balance") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let (sym, addr) = body.split_once('|').unwrap_or(("", ""));
            let json = query_mainnet_balance(sym.trim(), addr.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/launch-rom") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let rom_path = Path::new(body.trim());
            if !rom_path.is_file() {
                send_response(&mut stream, "200 OK", "application/json", r#"{"ok":false,"error":"ROM file not found"}"#);
                return;
            }
            let json = if find_in_path("retroarch") {
                let mut cmd = std::process::Command::new("retroarch");
                if let Some(core_so) = find_libretro_core_for_rom(rom_path) {
                    cmd.arg("-L").arg(core_so);
                }
                let _ = cmd.arg(rom_path).spawn();
                format!(r#"{{"ok":true,"message":"Launched {} in external RetroArch"}}"#, json_escape(body.trim()))
            } else {
                r#"{"ok":false,"error":"External RetroArch not installed — playing directly on the CRT TV instead!"}"#.to_string()
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/vault-status") => {
            let vp = default_vault_path();
            let exists = vp.exists();
            let (spent_cents, _, count) = verify_and_sum_ledger(&default_ledger_path()).unwrap_or((0, String::new(), 0));
            let json = format!(
                r#"{{"exists":{},"path":"{}","cipher":"AES-256-CBC + PBKDF2-SHA256 (600k) + HKDF-HMAC-SHA256","x402_spent_cents":{},"x402_entries":{}}}"#,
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
        ("POST", "/api/vault-import") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let mut b_lines = body.lines();
            let seed_hex = b_lines.next().unwrap_or("").trim();
            let passphrase = b_lines.next().unwrap_or("").trim();
            let vp = default_vault_path();
            let json = match import_encrypted_vault(&vp, seed_hex, passphrase) {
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
        ("GET", "/api/encryption-proof") => {
            let json = format_audit_json(&run_system_encryption_audit());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/vault-verify-proof") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let vp = default_vault_path();
            let json = match verify_vault_with_passphrase(&vp, body.trim()) {
                Ok(v) => format_verification_json(&v),
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            };
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/security-suite") => {
            let ksec = probe_kernel_security();
            let json = format!(
                r#"{{"landlock":{},"landlock_abi":{},"lsm":"{}","seccomp":{},"bwrap":{},"clamav":{},"clamtk":{},"opensnitch":{},"portmaster":{},"keepassxc":{},"rkhunter":{},"bleachbit":{},"wireshark":{},"nmap":{},"lynis":{},"mat2":{},"yara":{},"wireguard":{},"tor":{}}}"#,
                ksec.landlock_enabled,
                ksec.landlock_abi.unwrap_or(0),
                json_escape(&ksec.apparmor_or_selinux),
                ksec.seccomp_supported,
                find_in_path("bwrap"),
                find_in_path("clamscan"),
                find_in_path("clamtk"),
                find_in_path("opensnitch-ui") || find_in_path("opensnitchd"),
                portmaster_installed(),
                find_in_path("keepassxc"),
                find_in_path("rkhunter"),
                find_in_path("bleachbit"),
                find_in_path("wireshark") || find_in_path("tshark"),
                find_in_path("nmap"),
                find_in_path("lynis") || Path::new("/usr/sbin/lynis").is_file(),
                find_in_path("mat2"),
                find_in_path("yara"),
                find_in_path("wg"),
                find_in_path("tor")
            );
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/security-pkg") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let (action, tool) = body.split_once('|').unwrap_or(("", ""));
            let json = manage_security_pkg(action.trim(), tool.trim());
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/security-launch") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let json = launch_security_tool(body.trim());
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
        ("GET", "/api/ollama-docker-status") => {
            let json = ollama_docker_status_json();
            send_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/ollama-docker") => {
            if auth_token != session_token {
                send_response(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let (action, model) = body.split_once('|').unwrap_or((body.trim(), "llama3.2"));
            let json = manage_ollama_docker(action.trim(), model.trim());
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

fn serve_asset_binary(stream: &mut TcpStream, path: &str, content_type: &str) {
    let bytes = fs::read(path)
        .or_else(|_| fs::read(format!("/usr/share/project-rad/{}", path)));
    if let Ok(b) = bytes {
        send_binary(stream, "200 OK", content_type, &b);
    } else {
        send_response(stream, "404 Not Found", "text/plain", "not found");
    }
}

fn serve_html_with_token(stream: &mut TcpStream, path: &str, session_token: &str) {
    let html = fs::read_to_string(path)
        .or_else(|_| fs::read_to_string(format!("/usr/share/project-rad/{}", path)))
        .unwrap_or_else(|_| {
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
                r#"{{"chain":"{}","symbol":"{}","network":"{}","curve":"{}","address_format":"{}","address":"{}","pubkey":"{}","path":"{}","explorer_base":"{}"}}"#,
                json_escape(a.chain),
                json_escape(a.symbol),
                json_escape(a.network),
                json_escape(a.curve),
                json_escape(a.address_format),
                json_escape(&a.address),
                json_escape(&a.pubkey_hex),
                json_escape(a.derivation_path),
                json_escape(a.explorer_base)
            )
        })
        .collect();
    let rec = match &v.recovery_seed_hex {
        Some(h) => format!(r#""{}""#, json_escape(h)),
        None => "null".to_string(),
    };
    format!(
        r#"{{"ok":true,"vault_id":"{}","cipher":"{}","recovery_seed_hex":{},"accounts":[{}]}}"#,
        json_escape(&v.vault_id),
        json_escape(v.cipher),
        rec,
        accs.join(",")
    )
}

fn rom_folders_file() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    base.join("project-rad").join("rom-folders.txt")
}

fn expand_tilde(p: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/rad".to_string());
        return format!("{}/{}", home, rest);
    }
    if p == "~" {
        return std::env::var("HOME").unwrap_or_else(|_| "/home/rad".to_string());
    }
    p.to_string()
}

fn load_rom_folders() -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/rad".to_string());
    let default_dir = std::path::PathBuf::from(&home).join("Games").join("ROMs").display().to_string();
    let cfg = rom_folders_file();
    let mut dirs: Vec<String> = fs::read_to_string(&cfg)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if dirs.is_empty() {
        dirs.push(default_dir);
    }
    dirs
}

fn save_rom_folders(dirs: &[String]) -> Result<(), String> {
    let cfg = rom_folders_file();
    if let Some(parent) = cfg.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&cfg, dirs.join("\n")).map_err(|e| e.to_string())
}

fn add_rom_folder(dir: &str) -> Result<(), String> {
    let mut dirs = load_rom_folders();
    if !dirs.iter().any(|d| d == dir) {
        dirs.push(dir.to_string());
    }
    save_rom_folders(&dirs)
}

fn remove_rom_folder(dir: &str) -> Result<(), String> {
    let mut dirs = load_rom_folders();
    dirs.retain(|d| d != dir);
    save_rom_folders(&dirs)
}

fn pick_folder_dialog() -> Option<String> {
    if find_in_path("zenity") {
        let out = std::process::Command::new("zenity")
            .args(["--file-selection", "--directory", "--title=Select ROMs Folder for Project RAD Game Room"])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    if find_in_path("kdialog") {
        let out = std::process::Command::new("kdialog")
            .args(["--getexistingdirectory", "."])
            .output()
            .ok()?;
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn scan_roms_recursive(dir: &Path, depth: u8, items: &mut Vec<String>) {
    if depth == 0 || items.len() >= 1000 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_roms_recursive(&p, depth - 1, items);
            continue;
        }
        if !p.is_file() {
            continue;
        }
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let (sys, core) = match ext.as_str() {
            "nes" | "fds" => ("NES", "nestopia"),
            "sfc" | "smc" => ("SNES", "snes9x"),
            "a26" | "a78" => ("ATARI", "stella"),
            "gb" | "gbc" | "gba" => ("GBA/GB", "mgba"),
            "md" | "gen" | "smd" | "sms" | "gg" => ("GENESIS", "genesis_plus_gx"),
            "n64" | "z64" | "v64" => ("N64", "mupen64plus_next"),
            "pce" => ("TG16", "mednafen_pce_fast"),
            "cue" | "chd" | "bin" | "iso" => ("PS1", "pcsx_rearmed"),
            "zip" | "7z" => ("ARCADE", "fbneo"),
            _ => continue,
        };
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("rom");
        items.push(format!(
            r#"{{"name":"{}","path":"{}","system":"{}","core":"{}"}}"#,
            json_escape(name),
            json_escape(&p.display().to_string()),
            sys,
            core
        ));
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn read_allowed_rom(raw_path: &str) -> Option<Vec<u8>> {
    let target = fs::canonicalize(Path::new(raw_path)).ok()?;
    if !target.is_file() {
        return None;
    }
    let allowed = load_rom_folders().iter().any(|dir| {
        fs::canonicalize(Path::new(dir))
            .map(|d| target.starts_with(&d))
            .unwrap_or(false)
    });
    if !allowed {
        return None;
    }
    fs::read(&target).ok()
}

fn find_libretro_core_for_rom(rom_path: &Path) -> Option<String> {
    let ext = rom_path.extension()?.to_str()?.to_ascii_lowercase();
    let core_name = match ext.as_str() {
        "nes" | "fds" => "nestopia_libretro.so",
        "sfc" | "smc" => "snes9x_libretro.so",
        "a26" | "a78" => "stella_libretro.so",
        "gb" | "gbc" | "gba" => "mgba_libretro.so",
        "md" | "gen" | "smd" | "sms" | "gg" => "genesis_plus_gx_libretro.so",
        "n64" | "z64" | "v64" => "mupen64plus_next_libretro.so",
        "cue" | "chd" | "bin" | "iso" => "pcsx_rearmed_libretro.so",
        "zip" | "7z" => "fbneo_libretro.so",
        _ => return None,
    };
    for dir in [
        "/usr/lib/x86_64-linux-gnu/libretro",
        "/usr/lib/libretro",
        "/usr/local/lib/libretro",
    ] {
        let p = Path::new(dir).join(core_name);
        if p.is_file() {
            return Some(p.display().to_string());
        }
    }
    None
}

fn build_roms_json() -> String {
    let folders = load_rom_folders();
    let mut items = Vec::new();
    for f in &folders {
        scan_roms_recursive(Path::new(f), 4, &mut items);
    }
    let folder_json: Vec<String> = folders
        .iter()
        .map(|f| format!(r#""{}""#, json_escape(f)))
        .collect();
    let primary_dir = folders.first().map(|s| s.as_str()).unwrap_or("~/Games/ROMs");
    format!(
        r#"{{"ok":true,"dir":"{}","folders":[{}],"retroarch":{},"roms":[{}]}}"#,
        json_escape(primary_dir),
        folder_json.join(","),
        find_in_path("retroarch"),
        items.join(",")
    )
}

fn curl_post_json(url: &str, payload: &str) -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "6",
            "-H",
            "Content-Type: application/json",
            "-d",
            payload,
            url,
        ])
        .output()
        .map_err(|e| format!("curl error: {}", e))?;
    if !out.status.success() {
        return Err("RPC unreachable or offline".to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn curl_get_text(url: &str) -> Result<String, String> {
    let out = std::process::Command::new("curl")
        .args(["-fsS", "--max-time", "6", url])
        .output()
        .map_err(|e| format!("curl error: {}", e))?;
    if !out.status.success() {
        return Err("API unreachable or offline".to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn extract_json_str_or_num<'a>(json: &'a str, key: &str) -> Option<String> {
    let pat = format!(r#""{}""#, key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let val = rest[colon + 1..].trim_start();
    if let Some(after_q) = val.strip_prefix('"') {
        let end = after_q.find('"')?;
        Some(after_q[..end].to_string())
    } else {
        let end = val
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
            .unwrap_or(val.len());
        Some(val[..end].to_string())
    }
}

fn query_mainnet_balance(symbol: &str, address: &str) -> String {
    if address.is_empty() || address.contains('"') || address.contains('\\') {
        return r#"{"ok":false,"error":"invalid address"}"#.to_string();
    }
    match symbol {
        "XRP" | "XAH" => {
            let (rpc, unit) = if symbol == "XRP" {
                ("https://xrplcluster.com", "XRP")
            } else {
                ("https://xahau.network", "XAH")
            };
            let body = format!(
                r#"{{"method":"account_info","params":[{{"account":"{}","ledger_index":"validated"}}]}}"#,
                address
            );
            match curl_post_json(rpc, &body) {
                Ok(resp) => {
                    if resp.contains("actNotFound") {
                        format!(
                            r#"{{"ok":true,"balance":"0.000000 {}","status":"Unfunded on {} (ready to receive {} + IOU tokens)","rpc":"{}"}}"#,
                            unit, unit, unit, rpc
                        )
                    } else if let Some(drops_str) = extract_json_str_or_num(&resp, "Balance") {
                        let drops: f64 = drops_str.parse().unwrap_or(0.0);
                        format!(
                            r#"{{"ok":true,"balance":"{:.6} {}","status":"Active mainnet account (supports native {} + Trustline IOU tokens)","rpc":"{}"}}"#,
                            drops / 1_000_000.0,
                            unit,
                            unit,
                            rpc
                        )
                    } else {
                        format!(r#"{{"ok":true,"balance":"0.000000 {}","status":"Connected to {}","rpc":"{}"}}"#, unit, rpc, rpc)
                    }
                }
                Err(e) => format!(r#"{{"ok":false,"error":"{} ({})"}}"#, json_escape(&e), rpc),
            }
        }
        "BTC" => {
            let url = format!("https://mempool.space/api/address/{}", address);
            match curl_get_text(&url) {
                Ok(resp) => {
                    let funded: i64 = extract_json_str_or_num(&resp, "funded_txo_sum")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let spent: i64 = extract_json_str_or_num(&resp, "spent_txo_sum")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let sats = (funded - spent).max(0);
                    format!(
                        r#"{{"ok":true,"balance":"{:.8} BTC ({} sats)","status":"Verified on Bitcoin Mainnet (mempool.space)","rpc":"https://mempool.space"}}"#,
                        (sats as f64) / 100_000_000.0,
                        sats
                    )
                }
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            }
        }
        "ETH" => {
            let rpc = "https://ethereum-rpc.publicnode.com";
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{}","latest"]}}"#,
                address
            );
            match curl_post_json(rpc, &body) {
                Ok(resp) => {
                    let hex_wei = extract_json_str_or_num(&resp, "result").unwrap_or_else(|| "0x0".to_string());
                    let wei = u128::from_str_radix(hex_wei.trim_start_matches("0x"), 16).unwrap_or(0);
                    let eth = (wei as f64) / 1e18;
                    format!(
                        r#"{{"ok":true,"balance":"{:.6} ETH","status":"Active EVM address (holds ETH + all ERC-20 / Base / Arbitrum tokens)","rpc":"{}"}}"#,
                        eth, rpc
                    )
                }
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            }
        }
        "SOL" => {
            let rpc = "https://api.mainnet-beta.solana.com";
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getBalance","params":["{}"]}}"#,
                address
            );
            match curl_post_json(rpc, &body) {
                Ok(resp) => {
                    let lamports: u64 = extract_json_str_or_num(&resp, "value")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    format!(
                        r#"{{"ok":true,"balance":"{:.6} SOL","status":"Active Solana address (holds SOL + all SPL tokens)","rpc":"{}"}}"#,
                        (lamports as f64) / 1_000_000_000.0,
                        rpc
                    )
                }
                Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
            }
        }
        "XMR" => r#"{"ok":true,"balance":"Private (View-Key Required)","status":"Monero balances are encrypted on-chain by design — scan locally with your View Key in Monero CLI/Feather.","rpc":"local-view-key"}"#.to_string(),
        "ZEC" => r#"{"ok":true,"balance":"Check Explorer / Lightwalletd","status":"Valid Zcash Mainnet t1 address — click Explorer to inspect transparent UTXOs or use Zashi/YWallet for shielded pool.","rpc":"zcashblockexplorer.com"}"#.to_string(),
        _ => r#"{"ok":false,"error":"unsupported chain symbol"}"#.to_string(),
    }
}

fn security_tool_packages(tool: &str) -> Option<&'static [&'static str]> {
    match tool {
        "clamav" => Some(&["clamav", "clamtk"]),
        "opensnitch" => Some(&["opensnitch", "python3-opensnitch-ui"]),
        "keepassxc" => Some(&["keepassxc"]),
        "rkhunter" => Some(&["rkhunter"]),
        "bleachbit" => Some(&["bleachbit"]),
        "wireshark" => Some(&["wireshark", "tshark"]),
        "nmap" => Some(&["nmap"]),
        "lynis" => Some(&["lynis"]),
        "mat2" => Some(&["mat2"]),
        "yara" => Some(&["yara"]),
        "netsec" => Some(&["wireguard-tools", "tor", "torsocks"]),
        _ => None,
    }
}

fn portmaster_installed() -> bool {
    find_in_path("portmaster")
        || Path::new("/usr/lib/portmaster/portmaster").is_file()
        || Path::new("/opt/safing/portmaster/portmaster-start").is_file()
        || Path::new("/usr/bin/portmaster").is_file()
}

fn portmaster_deb_url_for_arch(arch: &str) -> &'static str {
    if arch.contains("aarch64") || arch.contains("arm64") {
        "https://updates.safing.io/latest/linux_arm64/packages/portmaster-installer.deb"
    } else {
        "https://updates.safing.io/latest/linux_amd64/packages/portmaster-installer.deb"
    }
}

fn is_allowed_security_tool(tool: &str) -> bool {
    tool == "portmaster" || security_tool_packages(tool).is_some()
}

fn manage_portmaster_pkg(action: &str) -> String {
    if action != "install" && action != "uninstall" {
        return r#"{"ok":false,"error":"Invalid action (expected install or uninstall)"}"#.to_string();
    }
    if !find_in_path("apt-get") {
        return r#"{"ok":false,"error":"apt-get not found on this host (available natively on Debian/Ubuntu/Pop!_OS/Project RAD OS)."}"#.to_string();
    }

    let has_nopass_sudo = std::process::Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !has_nopass_sudo && !find_in_path("pkexec") {
        return r#"{"ok":false,"error":"Elevation required. Run in Tubular terminal: wget https://updates.safing.io/latest/linux_amd64/packages/portmaster-installer.deb && sudo apt install -y ./portmaster-installer.deb"}"#.to_string();
    }

    let output = if action == "install" {
        let url = portmaster_deb_url_for_arch(&host_arch().to_string());
        let deb_path = "/tmp/rad-portmaster-installer.deb";
        let dl_ok = if find_in_path("curl") {
            std::process::Command::new("curl")
                .args(["-fsSL", "-o", deb_path, url])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else if find_in_path("wget") {
            std::process::Command::new("wget")
                .args(["-qO", deb_path, url])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            return r#"{"ok":false,"error":"curl or wget is required to fetch the official Safing Portmaster .deb installer."}"#.to_string();
        };
        if !dl_ok || !Path::new(deb_path).is_file() {
            return format!(
                r#"{{"ok":false,"error":"Failed to download official Safing Portmaster package from {}"}}"#,
                url
            );
        }
        let apt_res = if has_nopass_sudo {
            let _ = std::process::Command::new("sudo")
                .args(["-n", "apt-get", "update", "-qq"])
                .output();
            let res = std::process::Command::new("sudo")
                .arg("-n")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["apt-get", "install", "-y", deb_path])
                .output();
            if res.as_ref().map(|o| o.status.success()).unwrap_or(false) {
                let _ = std::process::Command::new("sudo")
                    .args(["-n", "systemctl", "enable", "--now", "portmaster"])
                    .output();
            }
            res
        } else {
            std::process::Command::new("pkexec")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["apt-get", "install", "-y", deb_path])
                .output()
        };
        let _ = fs::remove_file(deb_path);
        apt_res
    } else {
        let script = "systemctl stop portmaster 2>/dev/null || true; DEBIAN_FRONTEND=noninteractive apt-get remove -y portmaster || DEBIAN_FRONTEND=noninteractive apt-get remove -y portmaster-installer";
        if has_nopass_sudo {
            std::process::Command::new("sudo")
                .args(["-n", "sh", "-c", script])
                .output()
        } else {
            std::process::Command::new("pkexec")
                .args(["sh", "-c", script])
                .output()
        }
    };

    match output {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let tail: String = combined
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            if out.status.success() {
                format!(
                    r#"{{"ok":true,"action":"{}","tool":"portmaster","output":"{}"}}"#,
                    action,
                    json_escape(&tail)
                )
            } else {
                format!(
                    r#"{{"ok":false,"error":"Portmaster {} failed:\n{}"}}"#,
                    action,
                    json_escape(&tail)
                )
            }
        }
        Err(e) => format!(r#"{{"ok":false,"error":"failed to run Portmaster manager: {}"}}"#, json_escape(&e.to_string())),
    }
}

fn manage_security_pkg(action: &str, tool: &str) -> String {
    if !is_allowed_security_tool(tool) {
        return r#"{"ok":false,"error":"Unknown security tool ID"}"#.to_string();
    }
    if tool == "portmaster" {
        return manage_portmaster_pkg(action);
    }
    let Some(pkgs) = security_tool_packages(tool) else {
        return r#"{"ok":false,"error":"Unknown security tool ID"}"#.to_string();
    };
    if action != "install" && action != "uninstall" {
        return r#"{"ok":false,"error":"Invalid action (expected install or uninstall)"}"#.to_string();
    }
    if !find_in_path("apt-get") {
        return r#"{"ok":false,"error":"apt-get not found on this host (available natively on Debian/Ubuntu/Pop!_OS/Project RAD OS)."}"#.to_string();
    }

    // Build safe allowlisted apt-get invocation (never touches desktop meta-packages)
    let mut apt_args: Vec<&str> = Vec::new();
    if action == "install" {
        apt_args.extend_from_slice(&["apt-get", "install", "-y", "--no-install-recommends"]);
    } else {
        apt_args.extend_from_slice(&["apt-get", "remove", "-y"]);
    }
    apt_args.extend_from_slice(pkgs);

    // Prefer passwordless sudo (Project RAD OS), fallback to graphical pkexec prompt on desktop Linux
    let output = if std::process::Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
    {
        if action == "install" {
            let _ = std::process::Command::new("sudo")
                .args(["-n", "apt-get", "update", "-qq"])
                .output();
        }
        std::process::Command::new("sudo")
            .arg("-n")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(&apt_args)
            .output()
    } else if find_in_path("pkexec") {
        std::process::Command::new("pkexec")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(&apt_args)
            .output()
    } else {
        return format!(
            r#"{{"ok":false,"error":"Elevation required. Run in Tubular terminal: sudo {}"}}"#,
            json_escape(&apt_args.join(" "))
        );
    };

    match output {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let tail: String = combined
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            if out.status.success() {
                format!(
                    r#"{{"ok":true,"action":"{}","tool":"{}","output":"{}"}}"#,
                    action,
                    tool,
                    json_escape(&tail)
                )
            } else {
                format!(
                    r#"{{"ok":false,"error":"apt-get {} failed:\n{}"}}"#,
                    action,
                    json_escape(&tail)
                )
            }
        }
        Err(e) => format!(r#"{{"ok":false,"error":"failed to run package manager: {}"}}"#, json_escape(&e.to_string())),
    }
}

fn launch_security_tool(tool: &str) -> String {
    if tool == "portmaster" {
        if find_in_path("systemctl")
            && std::process::Command::new("sudo")
                .args(["-n", "true"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            let _ = std::process::Command::new("sudo")
                .args(["-n", "systemctl", "start", "portmaster"])
                .output();
        }
        let spawn_res = if Path::new("/usr/lib/portmaster/portmaster").is_file() {
            std::process::Command::new("/usr/lib/portmaster/portmaster").spawn()
        } else if Path::new("/opt/safing/portmaster/portmaster-start").is_file() {
            std::process::Command::new("/opt/safing/portmaster/portmaster-start")
                .arg("app")
                .spawn()
        } else if find_in_path("portmaster") {
            std::process::Command::new("portmaster").spawn()
        } else {
            return r#"{"ok":false,"error":"Portmaster is not installed yet. Click Install first."}"#.to_string();
        };
        return match spawn_res {
            Ok(_) => r#"{"ok":true,"message":"Launched Safing Portmaster GUI"}"#.to_string(),
            Err(e) => format!(
                r#"{{"ok":false,"error":"failed to launch Safing Portmaster: {}"}}"#,
                json_escape(&e.to_string())
            ),
        };
    }

    let bin = match tool {
        "clamav" => "clamtk",
        "opensnitch" => "opensnitch-ui",
        "keepassxc" => "keepassxc",
        "bleachbit" => "bleachbit",
        "wireshark" => "wireshark",
        _ => return r#"{"ok":false,"error":"This tool is a CLI/daemon service — run its command in Tubular terminal."}"#.to_string(),
    };
    if !find_in_path(bin) {
        return format!(r#"{{"ok":false,"error":"{} is not installed yet. Click Install first."}}"#, bin);
    }
    match std::process::Command::new(bin).spawn() {
        Ok(_) => format!(r#"{{"ok":true,"message":"Launched {} GUI"}}"#, bin),
        Err(e) => format!(r#"{{"ok":false,"error":"failed to launch {}: {}"}}"#, bin, json_escape(&e.to_string())),
    }
}

fn valid_ollama_model_name(m: &str) -> bool {
    !m.is_empty()
        && m.len() <= 64
        && m.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
}

fn docker_cmd_output(args: &[&str]) -> Result<std::process::Output, String> {
    let direct = std::process::Command::new("docker").args(args).output();
    if let Ok(out) = direct {
        if out.status.success() {
            return Ok(out);
        }
        // Retry with passwordless sudo if user isn't in docker group yet
        if std::process::Command::new("sudo")
            .args(["-n", "true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            if let Ok(sout) = std::process::Command::new("sudo")
                .arg("-n")
                .arg("docker")
                .args(args)
                .output()
            {
                return Ok(sout);
            }
        }
        return Ok(out);
    }
    Err("docker binary not found".to_string())
}

fn ollama_api_reachable() -> bool {
    std::net::TcpStream::connect_timeout(
        &"127.0.0.1:11434".parse().unwrap(),
        std::time::Duration::from_millis(350),
    )
    .is_ok()
}

fn ollama_docker_status_json() -> String {
    let docker_ok = find_in_path("docker");
    let api_ready = ollama_api_reachable();
    let nvidia = Path::new("/dev/nvidia0").exists();
    let mut container_running = false;
    let mut container_exists = false;
    if docker_ok {
        if let Ok(out) = docker_cmd_output(&[
            "ps",
            "--filter",
            "name=^/rad-ollama$",
            "--format",
            "{{.Names}}",
        ]) {
            container_running = String::from_utf8_lossy(&out.stdout).trim() == "rad-ollama";
        }
        if let Ok(out) = docker_cmd_output(&[
            "ps",
            "-a",
            "--filter",
            "name=^/rad-ollama$",
            "--format",
            "{{.Names}}",
        ]) {
            container_exists = String::from_utf8_lossy(&out.stdout).trim() == "rad-ollama";
        }
    }
    format!(
        r#"{{"docker_installed":{},"container_running":{},"container_exists":{},"ollama_api_ready":{},"nvidia":{}}}"#,
        docker_ok, container_running, container_exists, api_ready, nvidia
    )
}

fn manage_ollama_docker(action: &str, model_raw: &str) -> String {
    let model = if model_raw.is_empty() { "llama3.2" } else { model_raw };
    if !valid_ollama_model_name(model) {
        return r#"{"ok":false,"error":"Invalid Ollama model name"}"#.to_string();
    }

    if action == "uninstall" {
        if !find_in_path("docker") {
            return r#"{"ok":false,"error":"Docker is not installed"}"#.to_string();
        }
        return match docker_cmd_output(&["rm", "-f", "rad-ollama"]) {
            Ok(out) if out.status.success() => {
                r#"{"ok":true,"message":"Stopped and removed rad-ollama Docker container cleanly."}"#.to_string()
            }
            Ok(out) => format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(String::from_utf8_lossy(&out.stderr).trim())
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
        };
    }

    if action == "pull" {
        if !find_in_path("docker") {
            return r#"{"ok":false,"error":"Docker is not installed"}"#.to_string();
        }
        return match docker_cmd_output(&["exec", "rad-ollama", "ollama", "pull", model]) {
            Ok(out) if out.status.success() => format!(
                r#"{{"ok":true,"message":"Pulled model '{}' into rad-ollama container!"}}"#,
                json_escape(model)
            ),
            Ok(out) => format!(
                r#"{{"ok":false,"error":"{}"}}"#,
                json_escape(String::from_utf8_lossy(&out.stderr).trim())
            ),
            Err(e) => format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
        };
    }

    if action != "install" {
        return r#"{"ok":false,"error":"Unknown action (expected install, pull, or uninstall)"}"#.to_string();
    }

    // Step 1: Ensure docker.io is installed if missing
    if !find_in_path("docker") {
        if !find_in_path("apt-get") {
            return r#"{"ok":false,"error":"Docker not found. Install Docker Desktop / docker.io first."}"#.to_string();
        }
        let install_ok = if std::process::Command::new("sudo")
            .args(["-n", "true"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            let _ = std::process::Command::new("sudo")
                .args(["-n", "apt-get", "update", "-qq"])
                .output();
            std::process::Command::new("sudo")
                .args(["-n", "apt-get", "install", "-y", "--no-install-recommends", "docker.io"])
                .env("DEBIAN_FRONTEND", "noninteractive")
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else if find_in_path("pkexec") {
            std::process::Command::new("pkexec")
                .args(["apt-get", "install", "-y", "--no-install-recommends", "docker.io"])
                .env("DEBIAN_FRONTEND", "noninteractive")
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            return r#"{"ok":false,"error":"Docker not installed. Run in Tubular: sudo apt-get install -y docker.io"}"#.to_string();
        };
        if !install_ok {
            return r#"{"ok":false,"error":"Failed to install docker.io automatically."}"#.to_string();
        }
        let _ = std::process::Command::new("sudo")
            .args(["-n", "systemctl", "enable", "--now", "docker"])
            .output();
    }

    // Step 2: Start existing rad-ollama container OR run fresh loopback-only ollama/ollama:latest
    let exists = docker_cmd_output(&[
        "ps",
        "-a",
        "--filter",
        "name=^/rad-ollama$",
        "--format",
        "{{.Names}}",
    ])
    .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "rad-ollama")
    .unwrap_or(false);

    if exists {
        let _ = docker_cmd_output(&["start", "rad-ollama"]);
    } else {
        // Bind strictly to 127.0.0.1:11434 (Zero-Trust loopback-only!)
        let mut run_args = vec![
            "run",
            "-d",
            "--name",
            "rad-ollama",
            "--restart",
            "unless-stopped",
            "-p",
            "127.0.0.1:11434:11434",
            "-v",
            "rad-ollama-data:/root/.ollama",
        ];
        if Path::new("/dev/nvidia0").exists() && find_in_path("nvidia-ctk") {
            run_args.push("--gpus");
            run_args.push("all");
        }
        run_args.push("ollama/ollama:latest");

        match docker_cmd_output(&run_args) {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                return format!(
                    r#"{{"ok":false,"error":"docker run failed: {}"}}"#,
                    json_escape(String::from_utf8_lossy(&out.stderr).trim())
                );
            }
            Err(e) => return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e)),
        }
    }

    // Wait briefly for Ollama daemon inside container, then pull model
    std::thread::sleep(std::time::Duration::from_secs(2));
    let pull_note = match docker_cmd_output(&["exec", "rad-ollama", "ollama", "pull", model]) {
        Ok(out) if out.status.success() => format!("Model '{}' pulled and ready!", model),
        _ => format!(
            "Container running on 127.0.0.1:11434! Click Pull Model to finish downloading '{}'.",
            model
        ),
    };

    format!(
        r#"{{"ok":true,"message":"rad-ollama Docker container is LIVE (127.0.0.1:11434). {}"}}"#,
        json_escape(&pull_note)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesktopConf {
    wallpaper: String,
    resolution: String,
    scale: String,
    screen_sleep_min: String,
    system_sleep_min: String,
}

impl Default for DesktopConf {
    fn default() -> Self {
        Self {
            wallpaper: "synthwave-grid.jpg".to_string(),
            resolution: "1280x800".to_string(),
            scale: "1".to_string(),
            screen_sleep_min: "15".to_string(),
            system_sleep_min: "0".to_string(),
        }
    }
}

fn desktop_conf_path() -> std::path::PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
    base.join("project-rad").join("desktop.conf")
}

fn parse_desktop_conf(text: &str) -> DesktopConf {
    let mut cfg = DesktopConf::default();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.trim() {
                "WALLPAPER" => cfg.wallpaper = val.to_string(),
                "RESOLUTION" => cfg.resolution = val.to_string(),
                "SCALE" => cfg.scale = val.to_string(),
                "SCREEN_SLEEP_MIN" => cfg.screen_sleep_min = val.to_string(),
                "SYSTEM_SLEEP_MIN" => cfg.system_sleep_min = val.to_string(),
                _ => {}
            }
        }
    }
    cfg
}

fn format_desktop_conf(cfg: &DesktopConf) -> String {
    format!(
        "WALLPAPER={}\nRESOLUTION={}\nSCALE={}\nSCREEN_SLEEP_MIN={}\nSYSTEM_SLEEP_MIN={}\n",
        cfg.wallpaper, cfg.resolution, cfg.scale, cfg.screen_sleep_min, cfg.system_sleep_min
    )
}

fn load_desktop_conf() -> DesktopConf {
    match fs::read_to_string(desktop_conf_path()) {
        Ok(text) => parse_desktop_conf(&text),
        Err(_) => DesktopConf::default(),
    }
}

fn save_desktop_conf(cfg: &DesktopConf) -> Result<(), String> {
    let p = desktop_conf_path();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(p, format_desktop_conf(cfg)).map_err(|e| e.to_string())
}

fn is_valid_sleep_pair(screen_min: &str, system_min: &str) -> bool {
    let valid_screen = matches!(screen_min, "0" | "5" | "10" | "15" | "30" | "60");
    let valid_system = matches!(system_min, "0" | "15" | "30" | "60");
    valid_screen && valid_system
}

fn is_valid_power_action(action: &str) -> bool {
    matches!(
        action,
        "lock" | "screen-off" | "suspend" | "hibernate" | "reboot" | "poweroff"
    )
}

fn detect_primary_wayland_output() -> Option<String> {
    if !find_in_path("wlr-randr") {
        return None;
    }
    let out = std::process::Command::new("wlr-randr").output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    for line in txt.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty() {
            return line.split_whitespace().next().map(|s| s.to_string());
        }
    }
    None
}

fn desktop_settings_json() -> String {
    let cfg = load_desktop_conf();
    let wlr = find_in_path("wlr-randr");
    let swayidle = find_in_path("swayidle");
    let swaylock = find_in_path("swaylock");
    let out = detect_primary_wayland_output().unwrap_or_default();
    format!(
        r#"{{"wallpaper":"{}","resolution":"{}","scale":"{}","screen_sleep_min":"{}","system_sleep_min":"{}","wlr_randr":{},"swayidle":{},"swaylock":{},"output":"{}"}}"#,
        json_escape(&cfg.wallpaper),
        json_escape(&cfg.resolution),
        json_escape(&cfg.scale),
        json_escape(&cfg.screen_sleep_min),
        json_escape(&cfg.system_sleep_min),
        wlr,
        swayidle,
        swaylock,
        json_escape(&out)
    )
}

fn apply_desktop_wallpaper(name: &str) -> String {
    let allowed = matches!(name, "synthwave-grid.jpg" | "arcade-stars.jpg" | "pixel-gold.jpg");
    if !allowed {
        return r#"{"ok":false,"error":"Unknown wallpaper ID"}"#.to_string();
    }
    let mut cfg = load_desktop_conf();
    cfg.wallpaper = name.to_string();
    let _ = save_desktop_conf(&cfg);

    // Resolve installed or local wallpaper path
    let sys_path = format!("/usr/share/project-rad/ui/wallpapers/{}", name);
    let local_path = format!("ui/wallpapers/{}", name);
    let target = if Path::new(&sys_path).is_file() {
        sys_path
    } else {
        local_path
    };

    if find_in_path("swaybg") {
        let _ = std::process::Command::new("pkill").args(["-x", "swaybg"]).status();
        let _ = std::process::Command::new("swaybg")
            .args(["-i", &target, "-m", "fill"])
            .spawn();
        format!(r#"{{"ok":true,"message":"Wallpaper switched to '{}' and saved across reboots!"}}"#, name)
    } else {
        format!(r#"{{"ok":true,"message":"Saved '{}' to ~/.config/project-rad/desktop.conf (live swaybg switches automatically on Project RAD OS)."}}"#, name)
    }
}

fn apply_desktop_display(mode: &str, scale: &str) -> String {
    let valid_mode = matches!(
        mode,
        "1280x800" | "1280x720" | "1366x768" | "1440x900" | "1600x900" | "1920x1080" | "2560x1440" | "3840x2160"
    );
    let valid_scale = matches!(scale, "1" | "1.25" | "1.5" | "2");
    if !valid_mode || !valid_scale {
        return r#"{"ok":false,"error":"Unsupported resolution or scale preset"}"#.to_string();
    }
    let mut cfg = load_desktop_conf();
    cfg.resolution = mode.to_string();
    cfg.scale = scale.to_string();
    let _ = save_desktop_conf(&cfg);

    if let Some(output) = detect_primary_wayland_output() {
        // Try standard --mode first, then --custom-mode (works on VirtualBox virtual displays!)
        let ok = std::process::Command::new("wlr-randr")
            .args(["--output", &output, "--mode", mode, "--scale", scale])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || std::process::Command::new("wlr-randr")
                .args(["--output", &output, "--custom-mode", mode, "--scale", scale])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        if ok {
            return format!(
                r#"{{"ok":true,"message":"Applied {} @ {}x on Wayland display '{}' and saved across reboots!"}}"#,
                mode, scale, json_escape(&output)
            );
        }
        return format!(
            r#"{{"ok":false,"error":"Saved {} @ {}x, but display '{}' rejected that mode. Try another preset."}}"#,
            mode, scale, json_escape(&output)
        );
    }
    format!(
        r#"{{"ok":true,"message":"Saved {} @ {}x to ~/.config/project-rad/desktop.conf (applies live via wlr-randr on Project RAD OS)."}}"#,
        mode, scale
    )
}

fn apply_desktop_sleep(screen_min: &str, system_min: &str) -> String {
    if !is_valid_sleep_pair(screen_min, system_min) {
        return r#"{"ok":false,"error":"Invalid sleep timer preset"}"#.to_string();
    }
    let mut cfg = load_desktop_conf();
    cfg.screen_sleep_min = screen_min.to_string();
    cfg.system_sleep_min = system_min.to_string();
    if let Err(e) = save_desktop_conf(&cfg) {
        return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e));
    }

    if find_in_path("rad-desktop-ctl") {
        match std::process::Command::new("rad-desktop-ctl")
            .args(["sleep", screen_min, system_min])
            .status()
        {
            Ok(s) if s.success() => format!(
                r#"{{"ok":true,"message":"Sleep timers updated (Screen: {}m, Auto-Suspend: {}m) and saved across reboots!"}}"#,
                screen_min, system_min
            ),
            _ => r#"{"ok":false,"error":"Saved sleep timers, but rad-desktop-ctl reported an error."}"#.to_string(),
        }
    } else {
        format!(
            r#"{{"ok":true,"message":"Saved sleep policy (Screen: {}m, Suspend: {}m) to ~/.config/project-rad/desktop.conf (applies live via swayidle on Project RAD OS)."}}"#,
            screen_min, system_min
        )
    }
}

fn apply_desktop_power(action: &str) -> String {
    if !is_valid_power_action(action) {
        return r#"{"ok":false,"error":"Unsupported power action"}"#.to_string();
    }
    if find_in_path("rad-desktop-ctl") {
        let _ = std::process::Command::new("rad-desktop-ctl")
            .args(["power", action])
            .spawn();
        return format!(
            r#"{{"ok":true,"message":"Executing power action '{}'..."}}"#,
            action
        );
    }
    match action {
        "suspend" | "hibernate" | "reboot" | "poweroff" => {
            if find_in_path("systemctl") {
                let _ = std::process::Command::new("systemctl").arg(action).spawn();
                format!(r#"{{"ok":true,"message":"Triggered systemctl {}."}}"#, action)
            } else {
                r#"{"ok":false,"error":"systemctl not available on this host."}"#.to_string()
            }
        }
        "lock" => {
            if find_in_path("swaylock") {
                let _ = std::process::Command::new("swaylock")
                    .args(["-f", "-c", "050811"])
                    .spawn();
                r#"{"ok":true,"message":"Screen locked."}"#.to_string()
            } else {
                r#"{"ok":false,"error":"swaylock is preinstalled on Project RAD OS."}"#.to_string()
            }
        }
        _ => r#"{"ok":false,"error":"rad-desktop-ctl is preinstalled on Project RAD OS for Wayland screen DPMS off."}"#.to_string(),
    }
}

fn flowamp_deb_url() -> &'static str {
    "https://github.com/petebiggam357/flowamp/releases/download/v0.0.1-alpha/FlowAmp-0.0.1-alpha-linux-x64.deb"
}

fn gate_inspect_file_json(path_str: &str) -> String {
    let p = Path::new(path_str);
    if path_str.is_empty() || !p.is_file() {
        return format!(
            r#"{{"ok":false,"error":"File not found: {}"}}"#,
            json_escape(path_str)
        );
    }
    let info = match inspect_file(p) {
        Ok(i) => i,
        Err(e) => return format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(&e.to_string())),
    };
    let digest = sha256_file(p).map(|d| to_hex(&d)).unwrap_or_default();
    let filename = p.file_name().and_then(|n| n.to_str()).unwrap_or("target");
    let sandbox_path = format!("/app/{}", filename);
    let plan = plan_execution(&info, &sandbox_path, &[]);
    let profile = recommend_profile(&info.format, filename);
    let backend_ready = backend_available(&plan);

    let av_scan = if info.file_size <= 25 * 1024 * 1024 && find_in_path("clamscan") {
        match std::process::Command::new("clamscan")
            .args(["--no-summary", path_str])
            .output()
        {
            Ok(o) if o.status.success() => "CLEAN (ClamAV 0 threats)".to_string(),
            Ok(o) if o.status.code() == Some(1) => "THREAT DETECTED BY CLAMAV!".to_string(),
            _ => "ClamAV DB not updated".to_string(),
        }
    } else if find_in_path("clamscan") {
        "ClamAV available (file > 25MB skipped fast scan)".to_string()
    } else {
        "ClamAV not installed (Sandbox isolation still active)".to_string()
    };

    format!(
        r#"{{"ok":true,"path":"{}","format":"{}","arch":"{}","size_bytes":{},"sha256":"{}","runner":"{}","backend_ready":{},"required_ext":"{}","profile_label":"{}","security_note":"{}","recommended_network":{},"recommended_persistent":{},"av_scan":"{}"}}"#,
        json_escape(path_str),
        json_escape(&info.format.to_string()),
        json_escape(&info.arch.to_string()),
        info.file_size,
        digest,
        json_escape(&plan.runner_label),
        backend_ready,
        json_escape(plan.required_extension.unwrap_or("")),
        json_escape(profile.label),
        json_escape(profile.security_note),
        profile.recommended_network,
        profile.recommended_persistent,
        json_escape(&av_scan)
    )
}

fn gate_launch_sandbox(file_path: &str, allow_net: bool, persistent: bool, ro_ws: bool) -> String {
    let p = Path::new(file_path);
    if file_path.is_empty() || !p.is_file() {
        return r#"{"ok":false,"error":"Target file does not exist."}"#.to_string();
    }
    let rad_bin = if Path::new("/usr/bin/rad-run").is_file() {
        "/usr/bin/rad-run".to_string()
    } else {
        std::env::current_exe()
            .map(|e| e.display().to_string())
            .unwrap_or_else(|_| "rad-run".to_string())
    };
    let mut cmd_args = vec![rad_bin, "run".to_string()];
    if allow_net {
        cmd_args.push("--allow-net".to_string());
    }
    if persistent {
        cmd_args.push("--persistent".to_string());
    }
    if ro_ws {
        if let Some(parent) = p.parent() {
            cmd_args.push("--ro-workspace".to_string());
            cmd_args.push(parent.display().to_string());
        }
    }
    cmd_args.push(file_path.to_string());

    const TERMS: &[&str] = &[
        "tubular",
        "foot",
        "cosmic-term",
        "kitty",
        "alacritty",
        "xfce4-terminal",
        "konsole",
        "gnome-terminal",
        "xterm",
        "x-terminal-emulator",
    ];
    let Some(term) = TERMS.iter().copied().find(|t| find_in_path(t)) else {
        return r#"{"ok":false,"error":"No terminal emulator found to display sandboxed output."}"#.to_string();
    };

    let mut shell_cmd = String::new();
    for (idx, _) in cmd_args.iter().enumerate() {
        if idx > 0 {
            shell_cmd.push(' ');
        }
        shell_cmd.push_str(&format!("\"${}\"", idx + 1));
    }
    shell_cmd.push_str("; echo ''; printf 'Sandbox exited — Press Enter to close...'; read _");

    let mut cmd = std::process::Command::new(term);
    if term == "gnome-terminal" {
        cmd.arg("--");
    } else if term != "kitty" {
        cmd.arg("-e");
    }
    cmd.args(["sh", "-c", &shell_cmd, "_"]);
    for a in &cmd_args {
        cmd.arg(a);
    }

    match cmd.spawn() {
        Ok(_) => format!(
            r#"{{"ok":true,"message":"Launched '{}' inside Zero-Trust sandbox in '{}' terminal."}}"#,
            json_escape(file_path),
            json_escape(term)
        ),
        Err(e) => format!(
            r#"{{"ok":false,"error":"Failed to spawn terminal '{}': {}"}}"#,
            json_escape(term),
            json_escape(&e.to_string())
        ),
    }
}

fn build_deterministic_security_analysis() -> String {
    let audit = run_system_encryption_audit();
    let ksec = probe_kernel_security();
    let mut notes = Vec::new();
    if !audit.vault.exists {
        notes.push("1. [VAULT] No encrypted RAD Vault created yet. Open /wallet to initialize an AES-256 + 600k PBKDF2 vault.");
    } else if !audit.vault.permissions_strict {
        notes.push("1. [VAULT] Restrict vault permissions immediately: chmod 0600 ~/.local/share/project-rad/rad-vault.enc");
    } else {
        notes.push("1. [VAULT] OK — Encrypted RADVAULT2 present with strict 0600 permissions and 0 cleartext leaks.");
    }
    if !audit.disk.luks_active && !audit.disk.amnesic_live_ram {
        notes.push("2. [DISK] Root filesystem is unencrypted ext4. For full hardware-theft immunity, boot 'Amnesic Live RAM Mode' in GRUB or use LUKS2 persistence.");
    } else {
        notes.push("2. [DISK] OK — Root disk/RAM posture protected.");
    }
    if audit.swap.active_swaps > 0 {
        notes.push("3. [SWAP] Active unencrypted swap detected. Run `sudo swapoff -a` to avoid leaking RAM secrets to disk.");
    } else {
        notes.push("3. [SWAP] OK — 0 active swap partitions/files.");
    }
    if ksec.landlock_enabled {
        notes.push("4. [KERNEL] OK — Landlock LSM & Seccomp supported for sandbox confinement.");
    } else {
        notes.push("4. [KERNEL] Warning — Landlock LSM disabled by host kernel.");
    }
    if audit.ledger.valid {
        notes.push("5. [LEDGER] OK — x402 hash-chained spend ledger integrity verified.");
    } else {
        notes.push("5. [LEDGER] ALERT — x402 ledger failed SHA-256 chain check!");
    }
    notes.join("\n")
}

fn run_ai_security_analysis() -> String {
    let summary = build_deterministic_security_analysis();
    if ollama_api_reachable() {
        let prompt = format!(
            "You are Project RAD OS Offline Security Analyst. Summarize the most important 3 remediation actions concisely from this redacted system audit:\n{}",
            summary
        );
        let model = "llama3.2";
        if let Ok(reply) = query_local_ollama(model, &prompt) {
            return format!(
                r#"{{"ok":true,"source":"local-ollama ({})","analysis":"{}"}}"#,
                json_escape(model),
                json_escape(&reply)
            );
        }
    }
    let fallback = format!(
        "{}\n\n(Tip: Start 1-Click Docker Ollama in Control Center for natural-language AI explanations.)",
        summary
    );
    format!(
        r#"{{"ok":true,"source":"deterministic-offline-audit","analysis":"{}"}}"#,
        json_escape(&fallback)
    )
}

fn launch_flowamp() -> String {
    let mut cmd = if Path::new("/usr/bin/rad-flowamp").is_file() {
        std::process::Command::new("/usr/bin/rad-flowamp")
    } else if Path::new("os-builder/desktop-session/rad-flowamp").is_file() {
        let mut c = std::process::Command::new("sh");
        c.arg("os-builder/desktop-session/rad-flowamp");
        c
    } else if Path::new("/opt/FlowAmp/flowamp").is_file() {
        let mut c = std::process::Command::new("/opt/FlowAmp/flowamp");
        c.args(["--no-sandbox", "--password-store=basic"]);
        c
    } else if find_in_path("flowamp") {
        let mut c = std::process::Command::new("flowamp");
        c.args(["--no-sandbox", "--password-store=basic"]);
        c
    } else {
        return format!(
            r#"{{"ok":false,"error":"FlowAmp launcher not found. Download from {}"}}"#,
            flowamp_deb_url()
        );
    };

    match cmd.spawn() {
        Ok(_) => r#"{"ok":true,"message":"Launched FlowAmp Music Player"}"#.to_string(),
        Err(e) => format!(
            r#"{{"ok":false,"error":"Failed to launch FlowAmp: {}"}}"#,
            json_escape(&e.to_string())
        ),
    }
}

fn sanitize_bbs_name(name: &str) -> String {
    let mut cleaned: String = name
        .trim()
        .chars()
        .map(|c| if c == ' ' { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(40)
        .collect();
    if cleaned.is_empty() {
        cleaned = "Retro_BBS".to_string();
    }
    cleaned
}

fn is_valid_bbs_target(host: &str, port: &str, proto: &str) -> Result<u16, String> {
    if host.is_empty() || host.len() > 253 {
        return Err("BBS hostname is required (max 253 chars).".to_string());
    }
    if host.starts_with('-') || host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        return Err("BBS hostname must be a valid domain or IP address.".to_string());
    }
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err("BBS hostname contains invalid characters.".to_string());
    }
    let port_num: u16 = port
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| "BBS port must be a number between 1 and 65535.".to_string())?;
    if proto != "telnet" && proto != "ssh" {
        return Err("Unsupported BBS protocol (use telnet or ssh).".to_string());
    }
    Ok(port_num)
}

fn launch_bbs_terminal(name: &str, host: &str, port: u16, proto: &str) -> String {
    const TERMS: &[&str] = &[
        "tubular",
        "foot",
        "cosmic-term",
        "kitty",
        "alacritty",
        "xfce4-terminal",
        "konsole",
        "gnome-terminal",
        "xterm",
        "x-terminal-emulator",
    ];
    let Some(term) = TERMS.iter().copied().find(|t| find_in_path(t)) else {
        return r#"{"ok":false,"error":"No supported terminal emulator found in PATH (expected tubular, foot, kitty, or xterm)."}"#.to_string();
    };

    let port_s = port.to_string();
    let dialer = if Path::new("/usr/bin/rad-bbs-dial").is_file() {
        Some("/usr/bin/rad-bbs-dial")
    } else if Path::new("os-builder/desktop-session/rad-bbs-dial").is_file() {
        Some("os-builder/desktop-session/rad-bbs-dial")
    } else {
        None
    };

    let mut cmd = std::process::Command::new(term);
    if term == "gnome-terminal" {
        cmd.arg("--");
    } else if term != "kitty" {
        cmd.arg("-e");
    }

    if let Some(script) = dialer {
        cmd.args(["sh", script, name, host, &port_s, proto]);
    } else {
        let inline = if proto == "ssh" {
            r#"clear; printf 'ATDT %s:%s (ssh)\n' "$1" "$2"; ssh -o StrictHostKeyChecking=accept-new -p "$2" "$1"; printf '\nNO CARRIER — Press Enter to close...'; read _"#
        } else {
            r#"clear; printf 'ATDT %s:%s (telnet)\nCONNECT 57600/ARQ\n' "$1" "$2"; if command -v luit >/dev/null 2>&1 && command -v telnet >/dev/null 2>&1; then luit -encoding CP437 telnet "$1" "$2"; elif command -v telnet >/dev/null 2>&1; then telnet "$1" "$2"; else nc "$1" "$2"; fi; printf '\nNO CARRIER — Press Enter to close...'; read _"#
        };
        cmd.args(["sh", "-c", inline, "_", host, &port_s]);
    }

    match cmd.spawn() {
        Ok(_) => format!(
            r#"{{"ok":true,"terminal":"{}","name":"{}","host":"{}","port":{},"proto":"{}"}}"#,
            json_escape(term),
            json_escape(name),
            json_escape(host),
            port,
            json_escape(proto)
        ),
        Err(e) => format!(
            r#"{{"ok":false,"error":"Failed to spawn terminal '{}': {}"}}"#,
            json_escape(term),
            json_escape(&e.to_string())
        ),
    }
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

fn send_binary(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: public, max-age=3600\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn send_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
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

    #[test]
    fn desktop_conf_round_trip_and_sleep_power_validation() {
        let mut cfg = DesktopConf::default();
        assert_eq!(cfg.wallpaper, "synthwave-grid.jpg");
        assert_eq!(cfg.screen_sleep_min, "15");
        assert_eq!(cfg.system_sleep_min, "0");

        cfg.wallpaper = "arcade-stars.jpg".to_string();
        cfg.resolution = "1920x1080".to_string();
        cfg.scale = "1.25".to_string();
        cfg.screen_sleep_min = "30".to_string();
        cfg.system_sleep_min = "60".to_string();

        let serialized = format_desktop_conf(&cfg);
        let parsed = parse_desktop_conf(&serialized);
        assert_eq!(parsed, cfg);

        assert!(is_valid_sleep_pair("15", "0"));
        assert!(is_valid_sleep_pair("0", "60"));
        assert!(!is_valid_sleep_pair("99", "0"));
        assert!(!is_valid_sleep_pair("15", "5"));

        assert!(is_valid_power_action("lock"));
        assert!(is_valid_power_action("screen-off"));
        assert!(is_valid_power_action("suspend"));
        assert!(!is_valid_power_action("rm -rf /"));
    }

    #[test]
    fn validates_bbs_targets_and_sanitizes_names() {
        assert_eq!(is_valid_bbs_target("telehack.com", "23", "telnet"), Ok(23));
        assert_eq!(is_valid_bbs_target("vert.synchro.net", "23", "telnet"), Ok(23));
        assert_eq!(is_valid_bbs_target("absinthebbs.net", "1940", "telnet"), Ok(1940));
        assert_eq!(is_valid_bbs_target("20forbeers.com", "1337", "ssh"), Ok(1337));
        assert_eq!(is_valid_bbs_target("bbs.bottomlessabyss.net", "2023", "telnet"), Ok(2023));

        assert!(is_valid_bbs_target("", "23", "telnet").is_err());
        assert!(is_valid_bbs_target("-oProxyCommand=id", "23", "ssh").is_err());
        assert!(is_valid_bbs_target("bad;rm -rf /", "23", "telnet").is_err());
        assert!(is_valid_bbs_target("localhost", "23", "telnet").is_err());
        assert!(is_valid_bbs_target("telehack.com", "0", "telnet").is_err());
        assert!(is_valid_bbs_target("telehack.com", "70000", "telnet").is_err());
        assert!(is_valid_bbs_target("telehack.com", "23", "http").is_err());

        assert_eq!(sanitize_bbs_name("ACiD Black Flag!"), "ACiD_Black_Flag");
        assert_eq!(sanitize_bbs_name("   !!!   "), "Retro_BBS");
    }

    #[test]
    fn validates_portmaster_arch_urls_and_security_allowlist() {
        assert_eq!(
            portmaster_deb_url_for_arch("x86_64"),
            "https://updates.safing.io/latest/linux_amd64/packages/portmaster-installer.deb"
        );
        assert_eq!(
            portmaster_deb_url_for_arch("aarch64"),
            "https://updates.safing.io/latest/linux_arm64/packages/portmaster-installer.deb"
        );
        assert!(is_allowed_security_tool("portmaster"));
        assert!(is_allowed_security_tool("opensnitch"));
        assert!(is_allowed_security_tool("wireshark"));
        assert!(is_allowed_security_tool("nmap"));
        assert!(is_allowed_security_tool("lynis"));
        assert!(is_allowed_security_tool("mat2"));
        assert!(is_allowed_security_tool("yara"));
        assert!(!is_allowed_security_tool("rm -rf /"));
    }

    #[test]
    fn flowamp_release_deb_url_points_to_official_repo() {
        let url = flowamp_deb_url();
        assert!(url.starts_with("https://github.com/petebiggam357/flowamp/releases/"));
        assert!(url.ends_with(".deb"));
    }

    #[test]
    fn deterministic_security_analysis_produces_structured_report() {
        let report = build_deterministic_security_analysis();
        assert!(report.contains("1. [VAULT]"));
        assert!(report.contains("2. [DISK]"));
        assert!(report.contains("3. [SWAP]"));
        assert!(report.contains("4. [KERNEL]"));
        assert!(report.contains("5. [LEDGER]"));
    }
}

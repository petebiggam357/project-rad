mod drives;
mod github;
mod writer;

use drives::detect_usb_drives;
use github::{download_asset, fetch_latest_release};
use rad_pq::to_hex;
use rad_pq::wots::random_seed_32;
use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use writer::flash_image;

const WIZARD_HTML: &str = include_str!("wizard_ui.html");
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Config {
    port: u16,
    repo: String,
    dry_run: bool,
    open_browser: bool,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = Config {
        port: 7421,
        repo: "petebiggam357/project-rad".to_string(),
        dry_run: false,
        open_browser: true,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse().ok()) {
                    cfg.port = p;
                }
            }
            "--repo" => {
                i += 1;
                if let Some(r) = args.get(i) {
                    cfg.repo = r.clone();
                }
            }
            "--dry-run" => cfg.dry_run = true,
            "--no-open" => cfg.open_browser = false,
            "-h" | "--help" => {
                println!(
                    "Project RAD — Cross-Platform GUI USB Flasher (v{VERSION})

USAGE:
  rad-flasher [--repo owner/repo] [--port 7421] [--dry-run] [--no-open]
"
                );
                return;
            }
            _ => {}
        }
        i += 1;
    }

    let token = random_seed_32()
        .map(|b| to_hex(&b))
        .unwrap_or_else(|_| "rad-flasher-session".to_string());

    let addr = format!("127.0.0.1:{}", cfg.port);
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| {
        eprintln!("error: could not bind loopback wizard on {}: {}", addr, e);
        std::process::exit(1);
    });

    let url = format!("http://{}", addr);
    println!("============================================================");
    println!("  ⚡ USB RADIZER — Project RAD Cross-Platform Flasher (v{VERSION})");
    println!("  GUI URL : {}", url);
    println!("  OS/Arch : {} ({})", env::consts::OS, env::consts::ARCH);
    println!("  Mode    : {}", if cfg.dry_run { "DRY RUN" } else { "LIVE WRITER" });
    println!("============================================================");

    if cfg.open_browser {
        open_native_browser(&url);
    }

    for stream in listener.incoming().flatten() {
        handle_client(stream, &cfg, &token);
    }
}

fn open_native_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/c", "start", "", url]).spawn();

    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();

    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

fn handle_client(mut stream: TcpStream, cfg: &Config, token: &str) {
    let mut buf = [0u8; 8192];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req.lines();
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let (method, path) = (parts[0], parts[1]);

    let mut auth = String::new();
    for line in &mut lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("x-rad-token") {
                auth = v.trim().to_string();
            }
        }
    }
    let body = req
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.trim())
        .unwrap_or("");

    match (method, path) {
        ("GET", "/") => {
            let html = WIZARD_HTML.replace(
                "</head>",
                &format!("<script>window.__RAD_TOKEN__ = \"{}\";</script></head>", token),
            );
            send(&mut stream, "200 OK", "text/html; charset=utf-8", &html);
        }
        ("GET", "/api/status") => {
            let json = format!(
                r#"{{"version":"{}","os":"{}","arch":"{}","default_repo":"{}","dry_run":{}}}"#,
                VERSION,
                env::consts::OS,
                env::consts::ARCH,
                esc(&cfg.repo),
                cfg.dry_run
            );
            send(&mut stream, "200 OK", "application/json", &json);
        }
        ("GET", "/api/drives") => {
            let drives = detect_usb_drives();
            let items: Vec<String> = drives
                .iter()
                .map(|d| {
                    format!(
                        r#"{{"device":"{}","size":"{}","model":"{}","os":"{}"}}"#,
                        esc(&d.device),
                        esc(&d.size),
                        esc(&d.model),
                        d.os
                    )
                })
                .collect();
            let json = format!(r#"{{"drives":[{}]}}"#, items.join(","));
            send(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/github-release") => {
            if auth != token {
                send(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let repo = if body.is_empty() { &cfg.repo } else { body };
            let json = match fetch_latest_release(repo) {
                Ok(rel) => {
                    let assets: Vec<String> = rel
                        .assets
                        .iter()
                        .map(|a| {
                            format!(
                                r#"{{"name":"{}","download_url":"{}","size_bytes":{}}}"#,
                                esc(&a.name),
                                esc(&a.download_url),
                                a.size_bytes
                            )
                        })
                        .collect();
                    format!(
                        r#"{{"tag":"{}","repo":"{}","assets":[{}]}}"#,
                        esc(&rel.tag),
                        esc(&rel.repo),
                        assets.join(",")
                    )
                }
                Err(e) => format!(r#"{{"error":"{}"}}"#, esc(&e)),
            };
            send(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/flash") => {
            if auth != token {
                send(&mut stream, "403 Forbidden", "application/json", r#"{"error":"invalid token"}"#);
                return;
            }
            let mut b_lines = body.lines();
            let source = b_lines.next().unwrap_or("").trim();
            let device = b_lines.next().unwrap_or("").trim();

            let image_path: Result<PathBuf, String> = if let Some(url) = source.strip_prefix("url:") {
                let dest = env::temp_dir().join("project-rad-release.img");
                download_asset(url, &dest).map(|_| dest)
            } else if let Some(local) = source.strip_prefix("local:") {
                Ok(PathBuf::from(local))
            } else {
                Err("invalid image source".to_string())
            };

            let json = match image_path.and_then(|p| flash_image(&p, device, cfg.dry_run)) {
                Ok(rep) => format!(
                    r#"{{"success":{},"dry_run":{},"sha256":"{}","command_preview":"{}","message":"{}"}}"#,
                    rep.success,
                    rep.dry_run,
                    esc(&rep.sha256_hex),
                    esc(&rep.command_preview),
                    esc(&rep.message)
                ),
                Err(e) => format!(r#"{{"error":"{}"}}"#, esc(&e)),
            };
            send(&mut stream, "200 OK", "application/json", &json);
        }
        _ => send(&mut stream, "404 Not Found", "application/json", r#"{"error":"not found"}"#),
    }
}

fn send(stream: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status, ctype, body.len(), body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

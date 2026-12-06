mod agent;
mod banner;
mod compat;
mod crypto;
mod crypto_primitives;
mod encryption_proof;
mod ext;
mod inspector;
mod landlock;
mod profiles;
mod router;
mod sandbox;
mod server;
mod usb_wizard;
mod vault;

use agent::cmd_agent;
use banner::{play_boot_animation, play_secret_1987, PROJECT_RAD_BBS_BANNER, TOTALLY_RADICAL_BANNER};
use compat::recommend_profile;
use crypto::cmd_crypto;
use encryption_proof::cmd_encryption_audit;
use ext::cmd_ext;
use inspector::{host_arch, inspect_file};
use landlock::probe_kernel_security;
use profiles::{prepare_app_sandbox, scan_extracted_macos_apps};
use rad_pq::{sha256_file, to_hex, verify_file_hybrid};
use router::{backend_available, find_in_path, plan_execution};
use sandbox::{execute_sandboxed, execute_with_native_landlock, SandboxConfig};
use server::serve_ui;
use usb_wizard::cmd_usb_wizard;
use std::env;
use std::path::{Path, PathBuf};
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!("{TOTALLY_RADICAL_BANNER}");
    println!(
        "\x1b[1;36m╔══════════════════════════════════════════════════════════════════════════════════════╗\x1b[0m
\x1b[1;36m║\x1b[0m \x1b[1;93mRAD COMMAND DIRECTORY\x1b[0m  (type \x1b[1;96mrad <command>\x1b[0m or \x1b[1;96mrad-run <command>\x1b[0m)                  \x1b[1;36m║\x1b[0m
\x1b[1;36m╠══════════════════════════════════════════════════════════════════════════════════════╣\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad inspect <file>\x1b[0m          Inspect ELF, .exe, .msi, .dmg, .apk, .ipa + SHA-256     \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad run [opts] <file>\x1b[0m       Launch any app inside a Zero-Trust Bubblewrap sandbox   \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad ext <list|fetch|verify>\x1b[0m Manage Hybrid PQ signed `.rad-ext` runtime layers       \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad agent <doctor|init|run>\x1b[0m Local-first AI-Agent runtime & `.rad-agent.toml` guard  \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad crypto <status|x402-*>\x1b[0m  Hardware crypto vault & hash-chained x402 spend caps    \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad encryption-audit [--json]\x1b[0m Proof of encryption report (vault, LUKS, swap, PQ)  \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad serve [--port 7420]\x1b[0m     Start live loopback Control Center UI & JSON API        \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad usb-wizard [--dry-run]\x1b[0m  Interactive USB setup wizard & safe image writer        \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad boot-splash [--fast]\x1b[0m    Play the retro 3D ANSI BBS Project RAD boot animation   \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m  \x1b[1;96mrad doctor\x1b[0m                  Audit CPU, Landlock LSM, Seccomp & installed runtimes   \x1b[1;36m║\x1b[0m
\x1b[1;36m╠══════════════════════════════════════════════════════════════════════════════════════╣\x1b[0m
\x1b[1;36m║\x1b[0m \x1b[1;95mSANDBOX FLAGS (`rad run`):\x1b[0m                                                           \x1b[1;36m║\x1b[0m
\x1b[1;36m║\x1b[0m   --allow-net   --persistent   --ai-agent   --ro-workspace <dir>   --verify-key <d>  \x1b[1;36m║\x1b[0m
\x1b[1;36m╚══════════════════════════════════════════════════════════════════════════════════════╝\x1b[0m
"
    );
}

fn cmd_doctor() {
    println!("{}", PROJECT_RAD_BBS_BANNER);
    println!("Project RAD System Doctor (v{VERSION})");
    println!("--------------------------------------------------");
    println!("Host CPU Architecture : {}", host_arch());
    println!(
        "Sandbox Engine (bwrap): {}",
        status_badge(find_in_path("bwrap"))
    );
    println!(
        "Windows Runner (wine) : {}",
        status_badge(find_in_path("wine"))
    );
    println!(
        "macOS Runner (darling): {}",
        status_badge(find_in_path("darling"))
    );
    println!(
        "DMG Unpacker (7z)     : {}",
        status_badge(find_in_path("7z"))
    );
    println!(
        "Android (waydroid/ATL): {}",
        status_badge(find_in_path("waydroid") || find_in_path("android-translation-layer"))
    );
    println!(
        "iOS (touchHLE/darling): {}",
        status_badge(find_in_path("touchHLE") || find_in_path("darling"))
    );
    println!(
        "Cross-CPU (box64/FEX) : {}",
        status_badge(find_in_path("box64") || find_in_path("FEXInterpreter"))
    );
    println!(
        "MicroVM (qemu-system) : {}",
        status_badge(
            find_in_path("qemu-system-x86_64") || find_in_path("qemu-system-aarch64")
        )
    );
    println!(
        "Image Tools (squashfs): {}",
        status_badge(find_in_path("mksquashfs"))
    );
    println!(
        "dm-verity (veritysetup): {}",
        status_badge(find_in_path("veritysetup") || Path::new("/usr/sbin/veritysetup").exists())
    );
    let ksec = probe_kernel_security();
    println!("--------------------------------------------------");
    println!("Kernel & Security Baseline:");
    println!("  - Landlock LSM           : {}", if ksec.landlock_enabled { "ENABLED" } else { "NOT ACTIVE" });
    println!("  - Mandatory Access (LSM) : {}", ksec.apparmor_or_selinux);
    println!("  - Seccomp Filtering      : {}", if ksec.seccomp_supported { "SUPPORTED" } else { "UNAVAILABLE" });
    println!("  - User Namespaces        : {}", if ksec.unprivileged_userns { "ENABLED" } else { "RESTRICTED" });
    println!("  - Default Network Policy : DENY ALL (--unshare-all)");
    println!("  - Host $HOME Isolation   : STRICT (ephemeral tmpfs /home/rad)");
    println!("  - Integrity Hash         : SHA-256 (FIPS 180-4)");
    println!("  - Hybrid PQ Signing      : WOTS+-SHA256-MERKLE16 + Ed25519 (`rad-sign`)");
}

fn status_badge(ok: bool) -> &'static str {
    if ok {
        "READY"
    } else {
        "NOT INSTALLED (on-demand .rad-ext)"
    }
}

fn cmd_inspect(path_str: &str) -> i32 {
    let path = Path::new(path_str);
    let info = match inspect_file(path) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: failed to inspect '{}': {}", path_str, e);
            return 1;
        }
    };
    let digest = match sha256_file(path) {
        Ok(d) => to_hex(&d),
        Err(e) => {
            eprintln!("error: failed to hash '{}': {}", path_str, e);
            return 1;
        }
    };

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target");
    let sandbox_path = format!("/app/{}", filename);
    let plan = plan_execution(&info, &sandbox_path, &[]);
    let profile = recommend_profile(&info.format, filename);

    println!("Project Rad Binary Inspection");
    println!("--------------------------------------------------");
    println!("File               : {}", path_str);
    println!("Size               : {} bytes", info.file_size);
    println!("SHA-256            : {}", digest);
    println!("Detected Format    : {}", info.format);
    println!("Target CPU Arch    : {}", info.arch);
    println!("Host CPU Arch      : {}", plan.host_arch);
    println!("Execution Runner   : {}", plan.runner_label);
    println!("Compat Profile     : {} ({})", profile.label, profile.id);
    println!(
        "Recommended Policy : network={}, persistent={}",
        if profile.recommended_network { "allow" } else { "deny" },
        if profile.recommended_persistent { "yes" } else { "ephemeral" }
    );
    if !profile.env_hints.is_empty() {
        println!("Runtime Env Hints  : {}", profile.env_hints.join(", "));
    }
    if let Some(ext) = plan.required_extension {
        println!("Required Extension : {}", ext);
    }
    if let Some(tr) = plan.translator {
        println!("CPU Translator     : {}", tr);
    }
    println!(
        "Backend Status     : {}",
        status_badge(backend_available(&plan))
    );
    println!("Security Policy    : {}", profile.security_note);
    for note in &plan.notes {
        println!("Note               : {}", note);
    }
    0
}

fn cmd_scan_dmg_dir(dir_str: &str) -> i32 {
    let bins = scan_extracted_macos_apps(Path::new(dir_str));
    if bins.is_empty() {
        println!("No macOS .app/Contents/MacOS binaries found in '{}'.", dir_str);
        return 0;
    }
    for bin in bins {
        if let Ok(info) = inspect_file(&bin) {
            println!("Found macOS App Binary: {} -> {} ({})", bin.display(), info.format, info.arch);
        }
    }
    0
}

fn cmd_run(args: &[String]) -> i32 {
    let mut allow_network = false;
    let mut dry_run = false;
    let mut persistent = false;
    let mut ai_agent_mode = false;
    let mut ro_workspace: Option<PathBuf> = None;
    let mut verify_key_dir: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut app_args: Vec<String> = Vec::new();
    let mut passthrough = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if passthrough {
            app_args.push(arg.clone());
            i += 1;
            continue;
        }
        match arg.as_str() {
            "--" => passthrough = true,
            "--allow-net" => allow_network = true,
            "--dry-run" => dry_run = true,
            "--persistent" => persistent = true,
            "--ai-agent" => ai_agent_mode = true,
            "--ro-workspace" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    ro_workspace = Some(PathBuf::from(v));
                } else {
                    eprintln!("error: --ro-workspace requires a directory path");
                    return 2;
                }
            }
            "--verify-key" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    verify_key_dir = Some(PathBuf::from(v));
                } else {
                    eprintln!("error: --verify-key requires a public key directory");
                    return 2;
                }
            }
            _ if target.is_none() && !arg.starts_with('-') => target = Some(arg.clone()),
            _ if target.is_some() => app_args.push(arg.clone()),
            other => {
                eprintln!("error: unknown option '{}'", other);
                return 2;
            }
        }
        i += 1;
    }

    let Some(path_str) = target else {
        eprintln!("error: missing target file for `rad-run run`");
        print_usage();
        return 2;
    };

    let path = Path::new(&path_str);

    // Optional Hybrid Post-Quantum signature gate before execution
    if let Some(ref pub_dir) = verify_key_dir {
        match verify_file_hybrid(pub_dir, path) {
            Ok(report) if report.is_valid() => {
                println!(
                    "[PQ VERIFIED] {} (SHA-256: {}, PQ: {}, Classical: {})",
                    path_str,
                    &report.file_sha256_hex[..16],
                    report.pq_alg,
                    report.classical_alg
                );
            }
            Ok(_) => {
                eprintln!("BLOCKED: Hybrid Post-Quantum signature verification FAILED for '{}'", path_str);
                return 1;
            }
            Err(e) => {
                eprintln!("BLOCKED: Could not verify signature for '{}': {}", path_str, e);
                return 1;
            }
        }
    }

    let info = match inspect_file(path) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: failed to inspect '{}': {}", path_str, e);
            return 1;
        }
    };

    let digest_hex = match sha256_file(path) {
        Ok(d) => to_hex(&d),
        Err(e) => {
            eprintln!("error: failed to hash '{}': {}", path_str, e);
            return 1;
        }
    };

    let persistent_paths = match prepare_app_sandbox(&info.format, &digest_hex, !persistent) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: failed to prepare isolated app sandbox: {}", e);
            return 1;
        }
    };

    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("target");
    let sandbox_path = format!("/app/{}", filename);
    let plan = plan_execution(&info, &sandbox_path, &app_args);

    if plan.command.is_empty() {
        eprintln!("blocked: {}", plan.runner_label);
        for note in &plan.notes {
            eprintln!("  - {}", note);
        }
        return 1;
    }

    if !dry_run && !backend_available(&plan) {
        eprintln!(
            "error: required runner '{}' is not installed on this host.",
            plan.command[0]
        );
        if let Some(ext) = plan.required_extension {
            eprintln!("hint : install or mount the signed '{}' extension.", ext);
        }
        return 1;
    }

    if !dry_run && !find_in_path("bwrap") {
        eprintln!("[WARN] Bubblewrap (`bwrap`) not found; falling back to native Linux Landlock LSM enforcement.");
        let mut cmd = std::process::Command::new(&plan.command[0]);
        cmd.args(&plan.command[1..]);
        let mut ro_paths = vec![
            "/usr".to_string(),
            "/bin".to_string(),
            "/sbin".to_string(),
            "/lib".to_string(),
            "/lib64".to_string(),
            "/etc".to_string(),
            path_str.clone(),
        ];
        if let Some(ref ws) = ro_workspace {
            ro_paths.push(ws.display().to_string());
        }
        let rw_paths = vec!["/tmp".to_string()];
        return match execute_with_native_landlock(&mut cmd, &ro_paths, &rw_paths) {
            Ok(status) => status.code().unwrap_or(0),
            Err(e) => {
                eprintln!("error: Landlock execution failed: {}", e);
                1
            }
        };
    }

    let cfg = SandboxConfig {
        allow_network,
        dry_run,
        ai_agent_mode,
        enforce_landlock: true,
        ro_workspace,
        persistent_paths,
    };

    match execute_sandboxed(path, &sandbox_path, &plan, &cfg) {
        Ok(status) => status.code().unwrap_or(0),
        Err(e) => {
            eprintln!("error: sandbox execution failed: {}", e);
            1
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("doctor") => {
            cmd_doctor();
            0
        }
        Some("inspect") => match args.get(1) {
            Some(path) => cmd_inspect(path),
            None => {
                eprintln!("error: missing file path for `rad-run inspect`");
                2
            }
        },
        Some("scan-dmg-dir") => match args.get(1) {
            Some(dir) => cmd_scan_dmg_dir(dir),
            None => {
                eprintln!("error: missing directory path for `rad-run scan-dmg-dir`");
                2
            }
        },
        Some("run") => cmd_run(&args[1..]),
        Some("ext") => cmd_ext(&args[1..]),
        Some("agent") => cmd_agent(&args[1..]),
        Some("crypto") => cmd_crypto(&args[1..]),
        Some("encryption-audit") => cmd_encryption_audit(&args[1..]),
        Some("usb-wizard") => cmd_usb_wizard(&args[1..]),
        Some("boot-splash") => {
            let fast = args.iter().any(|a| a == "--fast");
            play_boot_animation(fast);
            0
        }
        Some("--1987") | Some("1987") => {
            let fast = args.iter().any(|a| a == "--fast");
            play_secret_1987(fast);
            0
        }
        Some("serve") => {
            let port = if args.get(1).map(|s| s.as_str()) == Some("--port") {
                args.get(2)
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(7420)
            } else {
                7420
            };
            serve_ui(port)
        }
        Some("ui") => {
            let ui_path = Path::new("ui/index.html");
            if ui_path.exists() {
                let abs = ui_path.canonicalize().unwrap_or_else(|_| ui_path.to_path_buf());
                println!("Project Rad Control Center UI: file://{}", abs.display());
                if find_in_path("xdg-open") {
                    let _ = process::Command::new("xdg-open").arg(&abs).spawn();
                }
                0
            } else {
                eprintln!("error: ui/index.html not found in current directory");
                1
            }
        }
        Some("-h") | Some("--help") | Some("help") | None => {
            print_usage();
            0
        }
        Some(other) => {
            eprintln!("error: unknown subcommand '{}'", other);
            print_usage();
            2
        }
    };
    process::exit(code);
}

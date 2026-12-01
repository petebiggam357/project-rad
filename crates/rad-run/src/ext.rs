use rad_pq::verify_file_hybrid;
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn cmd_ext(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("list") => {
            let dir = args
                .get(1)
                .map(|s| s.as_str())
                .unwrap_or("os-builder/dist");
            list_extensions(Path::new(dir))
        }
        Some("verify") => match (args.get(1), args.get(2)) {
            (Some(pub_dir), Some(ext_file)) => {
                verify_extension(Path::new(pub_dir), Path::new(ext_file))
            }
            _ => {
                eprintln!("Usage: rad-run ext verify <pub-dir> <file.rad-ext>");
                2
            }
        },
        Some("mount") => {
            let dry_run = args.iter().any(|a| a == "--dry-run");
            let positional: Vec<&str> = args
                .iter()
                .skip(1)
                .filter(|a| !a.starts_with("--"))
                .map(|s| s.as_str())
                .collect();
            match positional.as_slice() {
                [pub_dir, ext_file, mountpoint] => mount_extension(
                    Path::new(pub_dir),
                    Path::new(ext_file),
                    Path::new(mountpoint),
                    dry_run,
                ),
                _ => {
                    eprintln!("Usage: rad-run ext mount <pub-dir> <file.rad-ext> <mountpoint> [--dry-run]");
                    2
                }
            }
        }
        Some("fetch") => match (args.get(1), args.get(2)) {
            (Some(repo), Some(ext_name)) => {
                let out_dir = args.get(3).map(|s| s.as_str()).unwrap_or("os-builder/dist");
                fetch_extension(repo, ext_name, Path::new(out_dir))
            }
            _ => {
                eprintln!("Usage: rad-run ext fetch <owner/repo> <ext-name.rad-ext> [out-dir]");
                2
            }
        },
        _ => {
            println!(
                "Project RAD Signed Extension Manager (`rad-run ext`)

USAGE:
  rad-run ext list [dir]                                         List .rad-ext bundles
  rad-run ext fetch <owner/repo> <name.rad-ext> [out-dir]        Download .rad-ext + .radsig from GitHub
  rad-run ext verify <pub-dir> <file.rad-ext>                    Verify Hybrid PQ + dm-verity
  rad-run ext mount <pub-dir> <file.rad-ext> <dir> [--dry-run]   Verify & mount read-only
"
            );
            0
        }
    }
}

fn list_extensions(dir: &Path) -> i32 {
    println!("Project Rad Extensions in '{}'", dir.display());
    println!("----------------------------------------------------------------");
    let Ok(entries) = fs::read_dir(dir) else {
        println!("(directory not found or empty)");
        return 0;
    };

    let mut count = 0;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("rad-ext") {
            count += 1;
            let size_kb = entry.metadata().map(|m| m.len() / 1024).unwrap_or(0);
            let has_sig = Path::new(&format!("{}.radsig", p.display())).exists();
            let has_verity = Path::new(&format!("{}.verity.roothash", p.display())).exists();
            println!(
                "  {:<34} {:>6} KB | PQ-Sig: {:<3} | dm-verity: {}",
                p.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
                size_kb,
                if has_sig { "YES" } else { "NO" },
                if has_verity { "YES" } else { "NO" }
            );
        }
    }
    if count == 0 {
        println!("  (no .rad-ext images found)");
    }
    0
}

fn verify_extension(pub_dir: &Path, ext_file: &Path) -> i32 {
    match verify_file_hybrid(pub_dir, ext_file) {
        Ok(report) => {
            println!("Extension Verification: {}", ext_file.display());
            println!("  SHA-256        : {} ({})", report.file_sha256_hex, ok(report.sha256_ok));
            println!("  PQ Signature   : {} ({})", report.pq_alg, ok(report.pq_ok));
            if let Some(c_ok) = report.classical_ok {
                println!("  Classical Sig  : {} ({})", report.classical_alg, ok(c_ok));
            }
            let roothash_path = format!("{}.verity.roothash", ext_file.display());
            if let Ok(rh) = fs::read_to_string(&roothash_path) {
                println!("  dm-verity Root : {}", rh.trim());
            }
            if report.is_valid() {
                println!("VERDICT: TRUSTED EXTENSION");
                0
            } else {
                eprintln!("VERDICT: REJECTED (TAMPERED EXTENSION)");
                1
            }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn mount_extension(pub_dir: &Path, ext_file: &Path, mountpoint: &Path, dry_run: bool) -> i32 {
    // Always verify Hybrid Post-Quantum signature BEFORE mounting!
    if verify_extension(pub_dir, ext_file) != 0 {
        eprintln!("BLOCKED: Refusing to mount untrusted or tampered extension.");
        return 1;
    }

    let verity_file = format!("{}.verity", ext_file.display());
    let roothash_file = format!("{}.verity.roothash", ext_file.display());
    let ext_name = ext_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("rad-ext");

    if dry_run {
        println!("[DRY RUN] Verified extension mount plan:");
        if let Ok(rh) = fs::read_to_string(&roothash_file) {
            println!(
                "  sudo veritysetup open {} {} {} {}",
                ext_file.display(),
                ext_name,
                verity_file,
                rh.trim()
            );
            println!(
                "  sudo mount -t squashfs -o ro /dev/mapper/{} {}",
                ext_name,
                mountpoint.display()
            );
        } else {
            println!(
                "  sudo mount -t squashfs -o loop,ro {} {}",
                ext_file.display(),
                mountpoint.display()
            );
        }
        return 0;
    }

    let status = Command::new("mount")
        .args(["-t", "squashfs", "-o", "loop,ro"])
        .arg(ext_file)
        .arg(mountpoint)
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("Mounted verified extension at '{}'", mountpoint.display());
            0
        }
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("error: mount failed (try running with sudo or --dry-run): {}", e);
            1
        }
    }
}

fn fetch_extension(repo: &str, ext_name: &str, out_dir: &Path) -> i32 {
    if ext_name.contains("..") || ext_name.contains('/') {
        eprintln!("error: invalid extension name '{}'", ext_name);
        return 2;
    }
    let _ = fs::create_dir_all(out_dir);
    let base = format!("https://github.com/{}/releases/latest/download", repo);
    let ext_dest = out_dir.join(ext_name);
    let sig_dest = out_dir.join(format!("{}.radsig", ext_name));

    println!("Fetching '{}' + Hybrid PQ signature from {}...", ext_name, repo);
    let s1 = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&ext_dest)
        .arg(format!("{}/{}", base, ext_name))
        .status();
    let s2 = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&sig_dest)
        .arg(format!("{}/{}.radsig", base, ext_name))
        .status();

    match (s1, s2) {
        (Ok(a), Ok(b)) if a.success() && b.success() => {
            println!("Downloaded '{}' and '{}'.", ext_dest.display(), sig_dest.display());
            println!("Next: verify with `rad-run ext verify <pub-dir> {}`", ext_dest.display());
            0
        }
        _ => {
            eprintln!("error: failed to fetch '{}' from GitHub Releases.", ext_name);
            1
        }
    }
}

fn ok(v: bool) -> &'static str {
    if v { "PASS" } else { "FAIL" }
}

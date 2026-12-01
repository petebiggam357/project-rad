use crate::banner::PROJECT_RAD_BBS_BANNER;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovableDrive {
    pub device: String,
    pub size: String,
    pub model: String,
}

/// Parse `lsblk -dn -o NAME,SIZE,TRAN,RM,MODEL` output and return ONLY removable USB drives.
/// Internal NVMe/SATA drives are strictly filtered out to prevent accidental host OS wipes.
pub fn parse_removable_usb_drives(lsblk_output: &str) -> Vec<RemovableDrive> {
    let mut drives = Vec::new();
    for line in lsblk_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0];
        let size = parts[1];
        let tran = parts[2];
        let rm = parts[3];
        let model = if parts.len() > 4 {
            parts[4..].join(" ")
        } else {
            "USB Storage".to_string()
        };

        // Strict safety filter: must be USB transport, removable (RM == 1), and non-empty (> 0B)
        if tran.eq_ignore_ascii_case("usb") && rm == "1" && size != "0B" {
            drives.push(RemovableDrive {
                device: format!("/dev/{}", name),
                size: size.to_string(),
                model,
            });
        }
    }
    drives
}

pub fn detect_usb_drives() -> Vec<RemovableDrive> {
    let Ok(out) = Command::new("lsblk")
        .args(["-dn", "-o", "NAME,SIZE,TRAN,RM,MODEL"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_removable_usb_drives(&text)
}

pub fn cmd_usb_wizard(args: &[String]) -> i32 {
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let list_only = args.iter().any(|a| a == "--list");

    println!("{}", PROJECT_RAD_BBS_BANNER);
    println!("  Project RAD — Simple USB Installer Wizard & Built-In Image Writer");
    println!("  ==================================================================\n");

    let drives = detect_usb_drives();

    if list_only {
        print_drives(&drives);
        return 0;
    }

    // Step 1: Locate built USB image
    let default_img = PathBuf::from("os-builder/dist/project-rad-0.0.1-alpha-x86_64.img");
    let img_path = args
        .iter()
        .find(|a| a.ends_with(".img") || a.ends_with(".iso"))
        .map(PathBuf::from)
        .unwrap_or(default_img);

    println!("[Step 1/3] OS Image");
    if img_path.exists() {
        let size_mb = img_path
            .metadata()
            .map(|m| m.len() / (1024 * 1024))
            .unwrap_or(0);
        println!("  Found image: {} ({} MB)\n", img_path.display(), size_mb);
    } else {
        println!("  Image not built yet: {}", img_path.display());
        println!("  To build the bootable UEFI USB image first, run:");
        println!("    sudo ./os-builder/build-usb-image.sh --alpine-usb --arch x86_64\n");
        if !dry_run {
            return 1;
        }
        println!("  (--dry-run active: continuing wizard preview)\n");
    }

    // Step 2: Detect removable USB drives only
    println!("[Step 2/3] Select Target USB Key (Internal drives are hidden for safety)");
    print_drives(&drives);

    if drives.is_empty() {
        println!("\n  Plug in a USB flash drive (>= 2 GB) and re-run `rad-run usb-wizard`.");
        return if dry_run { 0 } else { 1 };
    }

    if dry_run {
        println!(
            "\n[Step 3/3] [DRY RUN] Would flash '{}' -> '{}' using:",
            img_path.display(),
            drives[0].device
        );
        println!(
            "  sudo dd if={} of={} bs=4M conv=fsync status=progress",
            img_path.display(),
            drives[0].device
        );
        return 0;
    }

    print!("\nEnter USB number (1-{}), or 'q' to cancel: ", drives.len());
    let _ = io::stdout().flush();
    let mut choice = String::new();
    if io::stdin().read_line(&mut choice).is_err() {
        return 1;
    }
    let trimmed = choice.trim();
    if trimmed.eq_ignore_ascii_case("q") {
        println!("Cancelled. No drives were modified.");
        return 0;
    }
    let idx: usize = match trimmed.parse::<usize>() {
        Ok(n) if n >= 1 && n <= drives.len() => n - 1,
        _ => {
            eprintln!("error: invalid selection '{}'", trimmed);
            return 1;
        }
    };
    let target = &drives[idx];

    // Step 3: Explicit safety confirmation
    println!(
        "\n[Step 3/3] WARNING: ALL DATA on {} ({} — {}) will be erased!",
        target.device, target.size, target.model
    );
    print!("Type FLASH in all caps to begin writing: ");
    let _ = io::stdout().flush();
    let mut confirm = String::new();
    if io::stdin().read_line(&mut confirm).is_err() || confirm.trim() != "FLASH" {
        println!("Aborted. No data was written.");
        return 0;
    }

    write_image_to_usb(&img_path, &target.device)
}

fn print_drives(drives: &[RemovableDrive]) {
    if drives.is_empty() {
        println!("  (No removable USB drives detected)");
        return;
    }
    for (i, d) in drives.iter().enumerate() {
        println!("  [{}] {:<12} {:>7}  {}", i + 1, d.device, d.size, d.model);
    }
}

fn write_image_to_usb(img_path: &Path, device: &str) -> i32 {
    println!("\nWriting Project RAD OS to {} ...", device);
    let status = Command::new("dd")
        .arg(format!("if={}", img_path.display()))
        .arg(format!("of={}", device))
        .args(["bs=4M", "conv=fsync", "status=progress"])
        .status();

    match status {
        Ok(s) if s.success() => {
            let _ = Command::new("sync").status();
            println!("\nSUCCESS! Project RAD USB key is ready to boot.");
            0
        }
        Ok(s) => {
            eprintln!(
                "error: image write failed (exit {}). Re-run with `sudo rad-run usb-wizard` if permission was denied.",
                s.code().unwrap_or(1)
            );
            1
        }
        Err(e) => {
            eprintln!("error: failed to invoke dd: {}", e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_internal_drives_and_keeps_only_removable_usb() {
        let sample = "\
nvme0n1 1T     nvme 0 Samsung SSD 990 PRO
sda     2T     sata 0 WDC WD20EZBX
sdb     32G    usb  1 SanDisk Ultra Fit
sdc     128G   usb  0 External SSD NonRemovable
";
        let found = parse_removable_usb_drives(sample);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].device, "/dev/sdb");
        assert_eq!(found[0].size, "32G");
        assert_eq!(found[0].model, "SanDisk Ultra Fit");
    }
}

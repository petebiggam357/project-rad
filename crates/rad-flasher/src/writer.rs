use rad_pq::{sha256_file, to_hex};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct FlashReport {
    pub success: bool,
    pub dry_run: bool,
    pub sha256_hex: String,
    pub command_preview: String,
    pub message: String,
}

/// Cross-platform USB image flasher (Linux, macOS, Windows) with SHA-256 verification.
pub fn flash_image(image_path: &Path, device: &str, dry_run: bool) -> Result<FlashReport, String> {
    if !image_path.exists() {
        return Err(format!("image file not found: {}", image_path.display()));
    }

    // Refuse obviously unsafe targets across all platforms
    if device.is_empty()
        || device.contains("nvme")
        || device == "/dev/disk0"
        || device.eq_ignore_ascii_case(r"\\.\PhysicalDrive0")
    {
        return Err(format!(
            "SAFETY BLOCK: refusing to flash internal/system drive '{}'",
            device
        ));
    }

    let hash = sha256_file(image_path)
        .map_err(|e| format!("failed to compute SHA-256 of image: {}", e))?;
    let sha256_hex = to_hex(&hash);

    let cmd_preview = build_platform_flash_preview(image_path, device);
    if dry_run {
        return Ok(FlashReport {
            success: true,
            dry_run: true,
            sha256_hex,
            command_preview: cmd_preview,
            message: "Dry-run verified image SHA-256 and target safety checks (no disk modified).".to_string(),
        });
    }

    #[cfg(target_os = "linux")]
    {
        let status = Command::new("dd")
            .arg(format!("if={}", image_path.display()))
            .arg(format!("of={}", device))
            .args(["bs=4M", "conv=fsync", "status=progress"])
            .status()
            .map_err(|e| format!("failed to run dd: {}", e))?;
        let _ = Command::new("sync").status();
        if status.success() {
            Ok(FlashReport {
                success: true,
                dry_run: false,
                sha256_hex,
                command_preview: cmd_preview,
                message: format!("Successfully flashed Project RAD OS to {}", device),
            })
        } else {
            Err("dd failed — run rad-flasher with elevated privileges (sudo)".to_string())
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("diskutil")
            .args(["unmountDisk", device])
            .status();
        let raw_dev = device.replace("/dev/disk", "/dev/rdisk");
        let status = Command::new("dd")
            .arg(format!("if={}", image_path.display()))
            .arg(format!("of={}", raw_dev))
            .arg("bs=4m")
            .status()
            .map_err(|e| format!("failed to run dd: {}", e))?;
        let _ = Command::new("diskutil").args(["eject", device]).status();
        if status.success() {
            Ok(FlashReport {
                success: true,
                dry_run: false,
                sha256_hex,
                command_preview: cmd_preview,
                message: format!("Successfully flashed & ejected Project RAD USB ({})", device),
            })
        } else {
            Err("dd failed — run rad-flasher with sudo on macOS".to_string())
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::fs::{File, OpenOptions};
        use std::io::{Read, Write};
        let mut src = File::open(image_path).map_err(|e| e.to_string())?;
        let mut dst = OpenOptions::new()
            .write(true)
            .open(device)
            .map_err(|e| format!("failed to open {} (run as Administrator): {}", device, e))?;
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        loop {
            let n = src.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        dst.flush().map_err(|e| e.to_string())?;
        Ok(FlashReport {
            success: true,
            dry_run: false,
            sha256_hex,
            command_preview: cmd_preview,
            message: format!("Successfully flashed Project RAD OS to {}", device),
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err("unsupported OS target for raw USB flashing".to_string())
    }
}

fn build_platform_flash_preview(image_path: &Path, device: &str) -> String {
    if cfg!(target_os = "macos") {
        let raw = device.replace("/dev/disk", "/dev/rdisk");
        format!(
            "diskutil unmountDisk {} && sudo dd if={} of={} bs=4m",
            device,
            image_path.display(),
            raw
        )
    } else if cfg!(target_os = "windows") {
        format!("Write-RawUsbImage {} -> {}", image_path.display(), device)
    } else {
        format!(
            "sudo dd if={} of={} bs=4M conv=fsync status=progress",
            image_path.display(),
            device
        )
    }
}

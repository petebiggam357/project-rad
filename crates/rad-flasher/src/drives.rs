use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDrive {
    pub device: String,
    pub size: String,
    pub model: String,
    pub os: &'static str,
}

/// Detect removable USB drives safely on Linux, macOS, or Windows.
/// Internal OS drives are strictly excluded on every platform.
pub fn detect_usb_drives() -> Vec<UsbDrive> {
    #[cfg(target_os = "linux")]
    {
        let Ok(out) = Command::new("lsblk")
            .args(["-dn", "-o", "NAME,SIZE,TRAN,RM,MODEL"])
            .output()
        else {
            return Vec::new();
        };
        parse_linux_lsblk(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("diskutil")
            .args(["list", "external", "physical"])
            .output()
        else {
            return Vec::new();
        };
        parse_macos_diskutil(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(target_os = "windows")]
    {
        let ps = "Get-Disk | Where-Object { $_.BusType -eq 'USB' -and $_.Size -gt 0 } | ForEach-Object { \"$($_.Number)|$($_.Size)|$($_.FriendlyName)\" }";
        let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", ps])
            .output()
        else {
            return Vec::new();
        };
        parse_windows_get_disk(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[allow(dead_code)]
pub fn parse_linux_lsblk(output: &str) -> Vec<UsbDrive> {
    let mut drives = Vec::new();
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let (name, size, tran, rm) = (parts[0], parts[1], parts[2], parts[3]);
        if tran.eq_ignore_ascii_case("usb") && rm == "1" && size != "0B" {
            let model = if parts.len() > 4 {
                parts[4..].join(" ")
            } else {
                "USB Flash Drive".to_string()
            };
            drives.push(UsbDrive {
                device: format!("/dev/{}", name),
                size: size.to_string(),
                model,
                os: "linux",
            });
        }
    }
    drives
}

#[allow(dead_code)]
pub fn parse_macos_diskutil(output: &str) -> Vec<UsbDrive> {
    let mut drives = Vec::new();
    let mut current_dev: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/dev/disk") && trimmed.contains("external") && trimmed.contains("physical") {
            let dev = trimmed.split_whitespace().next().unwrap_or("").to_string();
            current_dev = Some(dev);
        } else if let Some(ref dev) = current_dev {
            if trimmed.starts_with("0:") {
                // Example: "0:      GUID_partition_scheme                        *31.0 GB    disk4"
                let size = trimmed
                    .split('*')
                    .nth(1)
                    .map(|s| {
                        let toks: Vec<&str> = s.split_whitespace().collect();
                        if toks.len() >= 2 {
                            format!("{} {}", toks[0], toks[1])
                        } else {
                            "External USB".to_string()
                        }
                    })
                    .unwrap_or_else(|| "External USB".to_string());
                drives.push(UsbDrive {
                    device: dev.clone(),
                    size,
                    model: "External Physical USB Disk".to_string(),
                    os: "macos",
                });
                current_dev = None;
            }
        }
    }
    drives
}

#[allow(dead_code)]
pub fn parse_windows_get_disk(output: &str) -> Vec<UsbDrive> {
    let mut drives = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(3, '|').collect();
        if parts.len() < 3 {
            continue;
        }
        let num = parts[0].trim();
        let bytes: u64 = parts[1].trim().parse().unwrap_or(0);
        if bytes == 0 {
            continue;
        }
        let gb = bytes as f64 / 1_000_000_000.0;
        drives.push(UsbDrive {
            device: format!(r"\\.\PhysicalDrive{}", num),
            size: format!("{:.1} GB", gb),
            model: parts[2].trim().to_string(),
            os: "windows",
        });
    }
    drives
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_macos_and_windows_usb_drives_safely() {
        let linux = "nvme0n1 1T nvme 0 Samsung\nsda 0B usb 1 Reader\nsdc 32G usb 1 Kingston DataTraveler\n";
        let l = parse_linux_lsblk(linux);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].device, "/dev/sdc");

        let mac = "/dev/disk4 (external, physical):\n   #: TYPE NAME SIZE IDENTIFIER\n   0: GUID_partition_scheme *31.0 GB disk4\n";
        let m = parse_macos_diskutil(mac);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].device, "/dev/disk4");
        assert_eq!(m[0].size, "31.0 GB");

        let win = "2|32015679488|SanDisk Ultra USB 3.0\n";
        let w = parse_windows_get_disk(win);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].device, r"\\.\PhysicalDrive2");
        assert_eq!(w[0].model, "SanDisk Ultra USB 3.0");
    }
}

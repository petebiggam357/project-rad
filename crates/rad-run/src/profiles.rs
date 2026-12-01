use crate::inspector::BinaryFormat;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Manages isolated per-app persistent sandbox state (e.g., Wine prefixes or DMG unpack dirs)
/// strictly under `~/.local/share/project-rad/sandboxes/<app-id>/` so apps never touch host `$HOME`.
#[derive(Debug, Clone)]
pub struct AppSandboxPaths {
    pub app_id: String,
    pub host_sandbox_home: PathBuf,
    pub wine_prefix_env: Option<&'static str>,
}

pub fn prepare_app_sandbox(
    format: &BinaryFormat,
    sha256_hex: &str,
    ephemeral: bool,
) -> io::Result<Option<AppSandboxPaths>> {
    if ephemeral {
        return Ok(None);
    }

    let app_id = sha256_hex.chars().take(16).collect::<String>();
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let sandbox_home = base
        .join("project-rad")
        .join("sandboxes")
        .join(&app_id);

    match format {
        BinaryFormat::WindowsPe | BinaryFormat::WindowsMsi => {
            fs::create_dir_all(sandbox_home.join(".wine"))?;
            Ok(Some(AppSandboxPaths {
                app_id,
                host_sandbox_home: sandbox_home,
                wine_prefix_env: Some("/home/rad/.wine"),
            }))
        }
        BinaryFormat::MacOsDmg => {
            fs::create_dir_all(sandbox_home.join("dmg-extract"))?;
            Ok(Some(AppSandboxPaths {
                app_id,
                host_sandbox_home: sandbox_home,
                wine_prefix_env: None,
            }))
        }
        _ => Ok(None),
    }
}

/// Inspect an extracted `.dmg` directory for `.app/Contents/MacOS/*` binaries.
pub fn scan_extracted_macos_apps(extract_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(extract_dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("app") {
            let macos_dir = p.join("Contents").join("MacOS");
            if let Ok(bins) = fs::read_dir(macos_dir) {
                for b in bins.flatten() {
                    if b.path().is_file() {
                        found.push(b.path());
                    }
                }
            }
        }
    }
    found
}

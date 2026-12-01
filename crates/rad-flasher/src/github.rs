use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct GithubRelease {
    pub tag: String,
    pub repo: String,
    pub assets: Vec<ReleaseAsset>,
}

/// Fetch the latest GitHub release metadata for `owner/repo` using native `curl`
/// (preinstalled on Windows 10/11, macOS, and Linux — zero TLS cross-compile deps).
pub fn fetch_latest_release(repo: &str) -> Result<GithubRelease, String> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo);
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "-H",
            "Accept: application/vnd.github+json",
            "-H",
            "User-Agent: Project-RAD-Flasher/0.0.1-alpha",
            &url,
        ])
        .output()
        .map_err(|e| format!("failed to invoke curl: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("GitHub API request failed: {}", stderr.trim()));
    }

    let body = String::from_utf8_lossy(&out.stdout);
    parse_github_release_json(repo, &body)
}

/// Download a release asset URL to `dest_path` using native `curl`.
pub fn download_asset(url: &str, dest_path: &Path) -> Result<(), String> {
    let status = Command::new("curl")
        .args(["-fL", "--retry", "2", "-o"])
        .arg(dest_path)
        .arg(url)
        .status()
        .map_err(|e| format!("failed to invoke curl: {}", e))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("download failed with status {:?}", status.code()))
    }
}

/// Lightweight, zero-dependency parser for GitHub's `/releases/latest` JSON payload.
pub fn parse_github_release_json(repo: &str, json: &str) -> Result<GithubRelease, String> {
    let tag = find_json_str(json, "tag_name").unwrap_or_else(|| "v0.0.1-alpha".to_string());
    let mut assets = Vec::new();

    // Scan each `browser_download_url` entry and pair with nearest preceding `name` & `size`
    let mut cursor = 0;
    let needle = "\"browser_download_url\"";
    while let Some(pos) = json[cursor..].find(needle) {
        let abs_pos = cursor + pos;
        let window_start = abs_pos.saturating_sub(600);
        let window = &json[window_start..abs_pos];

        let url = find_json_str(&json[abs_pos..], "browser_download_url").unwrap_or_default();
        let name = find_last_json_str(window, "name").unwrap_or_else(|| {
            url.rsplit('/').next().unwrap_or("project-rad.img").to_string()
        });
        let size_bytes = find_last_json_u64(window, "size").unwrap_or(0);

        if name.ends_with(".img")
            || name.ends_with(".iso")
            || name.ends_with(".img.zst")
            || name.ends_with(".rad-ext")
        {
            assets.push(ReleaseAsset {
                name,
                download_url: url,
                size_bytes,
            });
        }
        cursor = abs_pos + needle.len();
    }

    Ok(GithubRelease {
        tag,
        repo: repo.to_string(),
        assets,
    })
}

fn find_json_str(haystack: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = haystack.find(&pat)? + pat.len();
    let rest = haystack[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn find_last_json_str(haystack: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = haystack.rfind(&pat)? + pat.len();
    let rest = haystack[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn find_last_json_u64(haystack: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let idx = haystack.rfind(&pat)? + pat.len();
    let rest = haystack[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_release_assets() {
        let sample = r#"{
          "tag_name": "v0.0.1-alpha",
          "assets": [
            {
              "name": "project-rad-0.0.1-alpha-x86_64.img",
              "size": 950000000,
              "browser_download_url": "https://github.com/org/project-rad/releases/download/v0.0.1-alpha/project-rad-0.0.1-alpha-x86_64.img"
            },
            {
              "name": "checksums.txt",
              "size": 128,
              "browser_download_url": "https://github.com/org/project-rad/releases/download/v0.0.1-alpha/checksums.txt"
            }
          ]
        }"#;
        let rel = parse_github_release_json("org/project-rad", sample).unwrap();
        assert_eq!(rel.tag, "v0.0.1-alpha");
        assert_eq!(rel.assets.len(), 1);
        assert_eq!(rel.assets[0].name, "project-rad-0.0.1-alpha-x86_64.img");
        assert_eq!(rel.assets[0].size_bytes, 950000000);
    }
}

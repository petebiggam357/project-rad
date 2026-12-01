use crate::inspector::BinaryFormat;

#[derive(Debug, Clone)]
pub struct CompatProfile {
    pub id: &'static str,
    pub label: &'static str,
    pub recommended_network: bool,
    pub recommended_persistent: bool,
    pub env_hints: &'static [&'static str],
    pub security_note: &'static str,
}

/// Recommend a Zero-Trust compatibility & security profile based on binary format and filename.
pub fn recommend_profile(format: &BinaryFormat, filename: &str) -> CompatProfile {
    let lower = filename.to_ascii_lowercase();

    match format {
        BinaryFormat::WindowsPe | BinaryFormat::WindowsMsi => {
            if lower.contains("game") || lower.contains("steam") || lower.contains("dx") {
                CompatProfile {
                    id: "win-vulkan-game",
                    label: "Windows DirectX -> Vulkan (DXVK / VKD3D)",
                    recommended_network: false,
                    recommended_persistent: true,
                    env_hints: &["DXVK_ASYNC=1", "WINEESYNC=1", "WINEDLLOVERRIDES=winemenubuilder.exe=d"],
                    security_note: "Isolated Wine prefix; host $HOME hidden; enable --allow-net only for trusted multiplayer.",
                }
            } else {
                CompatProfile {
                    id: "win-desktop-isolated",
                    label: "Windows Desktop App (Zero-Trust Wine Prefix)",
                    recommended_network: false,
                    recommended_persistent: true,
                    env_hints: &["WINEDLLOVERRIDES=winemenubuilder.exe=d", "WINE_LARGE_ADDRESS_AWARE=1"],
                    security_note: "Network denied by default; isolated /home/rad/.wine prefix prevents host filesystem snooping.",
                }
            }
        }
        BinaryFormat::AndroidApk => CompatProfile {
            id: "android-vmfree-microg",
            label: "Android VM-Free Container (Waydroid / ATL + microG)",
            recommended_network: false,
            recommended_persistent: true,
            env_hints: &["RAD_ANDROID_MICROG=1", "RAD_ANDROID_BINDER=isolated"],
            security_note: "Runs natively on host Linux kernel without a VM; camera/mic/contacts gated via portals.",
        },
        BinaryFormat::IosIpa => CompatProfile {
            id: "ios-vmfree-hle",
            label: "iOS VM-Free High-Level Emulation (touchHLE / Darling)",
            recommended_network: false,
            recommended_persistent: false,
            env_hints: &["RAD_IOS_ENGINE=touchHLE"],
            security_note: "Ephemeral sandbox; legacy 32-bit UIKit/OpenGL ES supported; 64-bit SwiftUI/FairPlay DRM limited.",
        },
        BinaryFormat::MacOsDmg | BinaryFormat::MacOsMachO | BinaryFormat::MacOsUniversal => {
            CompatProfile {
                id: "macos-darwin-sandbox",
                label: "macOS Darwin Sandbox (Unpack + Darling)",
                recommended_network: false,
                recommended_persistent: false,
                env_hints: &["RAD_MACOS_DARLING=1"],
                security_note: "Extracts .dmg in isolated tmpfs; CLI Mach-O tools route to Darling.",
            }
        }
        BinaryFormat::LinuxElf | BinaryFormat::AppImage | BinaryFormat::Script(_) => {
            if lower.contains("agent") || lower.contains("ai") || lower.contains("llm") {
                CompatProfile {
                    id: "ai-agent-strict",
                    label: "AI-Agent Strict Sandbox (Read-Only Workspace)",
                    recommended_network: false,
                    recommended_persistent: false,
                    env_hints: &["RAD_AI_AGENT_SANDBOX=1"],
                    security_note: "Blocks prompt-injection exfiltration: network denied, secrets stripped, workspace read-only.",
                }
            } else {
                CompatProfile {
                    id: "linux-native-zerotrust",
                    label: "Linux Native Zero-Trust Sandbox",
                    recommended_network: false,
                    recommended_persistent: false,
                    env_hints: &["RAD_SANDBOX=1"],
                    security_note: "Ephemeral /home/rad tmpfs + network unshared + read-only OS root.",
                }
            }
        }
        BinaryFormat::Unknown => CompatProfile {
            id: "blocked-unknown",
            label: "Blocked (Unrecognized Format)",
            recommended_network: false,
            recommended_persistent: false,
            env_hints: &[],
            security_note: "Zero-Trust default: unrecognized binaries are blocked from execution.",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_appropriate_profiles() {
        assert_eq!(
            recommend_profile(&BinaryFormat::WindowsPe, "my-game.exe").id,
            "win-vulkan-game"
        );
        assert_eq!(
            recommend_profile(&BinaryFormat::AndroidApk, "chat.apk").id,
            "android-vmfree-microg"
        );
        assert_eq!(
            recommend_profile(&BinaryFormat::LinuxElf, "ai-agent-cli").id,
            "ai-agent-strict"
        );
    }
}

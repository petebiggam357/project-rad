use crate::inspector::{host_arch, BinaryFormat, BinaryInfo, CpuArch};
use std::env;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ExecutionPlan {
    pub host_arch: CpuArch,
    pub runner_label: String,
    pub required_extension: Option<&'static str>,
    pub translator: Option<&'static str>,
    pub command: Vec<String>,
    pub notes: Vec<String>,
}

/// Check if an executable exists in `$PATH`.
pub fn find_in_path(bin: &str) -> bool {
    let Some(paths) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

/// Compute how `rad-run` should execute a given inspected binary on the current host.
pub fn plan_execution(info: &BinaryInfo, sandbox_target_path: &str, app_args: &[String]) -> ExecutionPlan {
    let host = host_arch();
    let mut notes = Vec::new();

    match &info.format {
        BinaryFormat::LinuxElf | BinaryFormat::AppImage => {
            if info.arch == host || info.arch == CpuArch::Agnostic {
                let mut cmd = vec![sandbox_target_path.to_string()];
                cmd.extend(app_args.iter().cloned());
                ExecutionPlan {
                    host_arch: host,
                    runner_label: "Native Linux (Sandboxed)".to_string(),
                    required_extension: None,
                    translator: None,
                    command: cmd,
                    notes,
                }
            } else {
                let translator = pick_translator(&host, &info.arch);
                notes.push(format!(
                    "Cross-CPU execution required: {} binary on {} host.",
                    info.arch, host
                ));
                let mut cmd = vec![translator.to_string(), sandbox_target_path.to_string()];
                cmd.extend(app_args.iter().cloned());
                ExecutionPlan {
                    host_arch: host,
                    runner_label: format!("Cross-CPU Linux via {}", translator),
                    required_extension: Some("rad-xcpu.ext"),
                    translator: Some(translator),
                    command: cmd,
                    notes,
                }
            }
        }
        BinaryFormat::Script(_) => {
            let mut cmd = vec![sandbox_target_path.to_string()];
            cmd.extend(app_args.iter().cloned());
            ExecutionPlan {
                host_arch: host,
                runner_label: "Native Script Interpreter (Sandboxed)".to_string(),
                required_extension: None,
                translator: None,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::WindowsPe => {
            let translator = if info.arch != host && host == CpuArch::Arm64 {
                notes.push("ARM64 host running x86_64 Windows binary: requires Box64/FEX + Wine.".to_string());
                Some(pick_translator(&host, &info.arch))
            } else {
                None
            };
            notes.push("Windows PE binaries run inside an isolated Wine/Proton prefix with DXVK.".to_string());
            let mut cmd = Vec::new();
            if let Some(t) = translator {
                cmd.push(t.to_string());
            }
            cmd.push("wine".to_string());
            cmd.push(sandbox_target_path.to_string());
            cmd.extend(app_args.iter().cloned());
            ExecutionPlan {
                host_arch: host,
                runner_label: "Windows Compatibility Layer (Wine/Proton)".to_string(),
                required_extension: Some("rad-win.ext"),
                translator,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::WindowsMsi => {
            notes.push("MSI installer runs inside an isolated Wine prefix via msiexec.".to_string());
            let mut cmd = vec![
                "wine".to_string(),
                "msiexec".to_string(),
                "/i".to_string(),
                sandbox_target_path.to_string(),
            ];
            cmd.extend(app_args.iter().cloned());
            ExecutionPlan {
                host_arch: host,
                runner_label: "Windows MSI Installer (Wine/msiexec)".to_string(),
                required_extension: Some("rad-win.ext"),
                translator: None,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::MacOsMachO | BinaryFormat::MacOsUniversal => {
            notes.push("macOS Mach-O binaries route through Darling (CLI works best; Cocoa/Metal GUI is experimental).".to_string());
            let mut cmd = vec![
                "darling".to_string(),
                "shell".to_string(),
                sandbox_target_path.to_string(),
            ];
            cmd.extend(app_args.iter().cloned());
            ExecutionPlan {
                host_arch: host,
                runner_label: "macOS Compatibility Layer (Darling)".to_string(),
                required_extension: Some("rad-mac.ext"),
                translator: None,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::MacOsDmg => {
            notes.push("DMG disk images are unpacked in an isolated sandbox (`7z` / `apfs-fuse`) to inspect inner `.app` bundles.".to_string());
            notes.push("Full macOS GUI virtualization is restricted by Apple's EULA to Apple-branded hardware.".to_string());
            let cmd = vec![
                "7z".to_string(),
                "l".to_string(),
                sandbox_target_path.to_string(),
            ];
            ExecutionPlan {
                host_arch: host,
                runner_label: "macOS DMG Unpacker & Inspector".to_string(),
                required_extension: Some("rad-mac.ext"),
                translator: None,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::AndroidApk => {
            let use_atl = find_in_path("android-translation-layer");
            notes.push("VM-free Android execution: shares the host Linux kernel via Android Translation Layer (ATL) or Waydroid LXC + microG.".to_string());
            if host == CpuArch::X86_64 {
                notes.push("ARM64 JNI libraries inside APKs are translated transparently via libndk/libhoudini.".to_string());
            }
            let cmd = if use_atl {
                let mut c = vec![
                    "android-translation-layer".to_string(),
                    sandbox_target_path.to_string(),
                ];
                c.extend(app_args.iter().cloned());
                c
            } else {
                vec![
                    "waydroid".to_string(),
                    "app".to_string(),
                    "install".to_string(),
                    sandbox_target_path.to_string(),
                ]
            };
            let translator = if host == CpuArch::X86_64 {
                Some("libndk/libhoudini")
            } else {
                None
            };
            ExecutionPlan {
                host_arch: host,
                runner_label: if use_atl {
                    "Android Native Translation Layer (VM-Free ATL)".to_string()
                } else {
                    "Android Container Runtime (VM-Free Waydroid + microG)".to_string()
                },
                required_extension: Some("rad-android.ext"),
                translator,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::IosIpa => {
            notes.push("VM-free iOS execution: legacy 32-bit UIKit/OpenGL ES `.ipa` apps run via touchHLE (high-level emulation, no VM).".to_string());
            notes.push("Modern 64-bit iOS UIKit/SwiftUI/Metal apps & FairPlay-encrypted App Store IPAs are experimental/limited without an Apple Darwin kernel.".to_string());
            let mut cmd = vec![
                "touchHLE".to_string(),
                sandbox_target_path.to_string(),
            ];
            cmd.extend(app_args.iter().cloned());
            ExecutionPlan {
                host_arch: host,
                runner_label: "iOS High-Level Translator (VM-Free touchHLE / Darling)".to_string(),
                required_extension: Some("rad-ios.ext"),
                translator: None,
                command: cmd,
                notes,
            }
        }
        BinaryFormat::Unknown => {
            notes.push("Unrecognized binary format — refusing direct execution under Zero-Trust policy.".to_string());
            ExecutionPlan {
                host_arch: host,
                runner_label: "Blocked (Unknown Binary Format)".to_string(),
                required_extension: None,
                translator: None,
                command: Vec::new(),
                notes,
            }
        }
    }
}

fn pick_translator(host: &CpuArch, target: &CpuArch) -> &'static str {
    match (host, target) {
        (CpuArch::Arm64, CpuArch::X86_64) => {
            if find_in_path("FEXInterpreter") {
                "FEXInterpreter"
            } else {
                "box64"
            }
        }
        (_, CpuArch::Arm64) => "qemu-aarch64",
        (_, CpuArch::RiscV64) => "qemu-riscv64",
        (_, CpuArch::X86_64) => "qemu-x86_64",
        _ => "qemu-user",
    }
}

pub fn backend_available(plan: &ExecutionPlan) -> bool {
    let Some(first) = plan.command.first() else {
        return false;
    };
    if first.starts_with('/') || Path::new(first).exists() {
        return true;
    }
    find_in_path(first)
}

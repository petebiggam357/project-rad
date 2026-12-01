use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryFormat {
    LinuxElf,
    AppImage,
    WindowsPe,
    WindowsMsi,
    MacOsMachO,
    MacOsUniversal,
    MacOsDmg,
    AndroidApk,
    IosIpa,
    Script(String),
    Unknown,
}

impl fmt::Display for BinaryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BinaryFormat::LinuxElf => write!(f, "Linux ELF Executable"),
            BinaryFormat::AppImage => write!(f, "Linux AppImage"),
            BinaryFormat::WindowsPe => write!(f, "Windows PE (.exe/.dll)"),
            BinaryFormat::WindowsMsi => write!(f, "Windows Installer (.msi)"),
            BinaryFormat::MacOsMachO => write!(f, "macOS Mach-O Binary"),
            BinaryFormat::MacOsUniversal => write!(f, "macOS Universal (Fat) Binary"),
            BinaryFormat::MacOsDmg => write!(f, "macOS Disk Image (.dmg)"),
            BinaryFormat::AndroidApk => write!(f, "Android App Package (.apk)"),
            BinaryFormat::IosIpa => write!(f, "iOS App Archive (.ipa)"),
            BinaryFormat::Script(interp) => write!(f, "Executable Script ({})", interp),
            BinaryFormat::Unknown => write!(f, "Unknown Binary Format"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuArch {
    X86_64,
    X86,
    Arm64,
    Arm32,
    RiscV64,
    Multi(Vec<CpuArch>),
    Agnostic,
    Unknown(u32),
}

impl fmt::Display for CpuArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CpuArch::X86_64 => write!(f, "x86_64"),
            CpuArch::X86 => write!(f, "x86 (32-bit)"),
            CpuArch::Arm64 => write!(f, "arm64 (aarch64)"),
            CpuArch::Arm32 => write!(f, "arm32"),
            CpuArch::RiscV64 => write!(f, "riscv64"),
            CpuArch::Multi(archs) => {
                let names: Vec<String> = archs.iter().map(|a| a.to_string()).collect();
                write!(f, "Universal [{}]", names.join(" + "))
            }
            CpuArch::Agnostic => write!(f, "arch-agnostic"),
            CpuArch::Unknown(id) => write!(f, "unknown(0x{:x})", id),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub arch: CpuArch,
    pub file_size: u64,
}

pub fn host_arch() -> CpuArch {
    match std::env::consts::ARCH {
        "x86_64" => CpuArch::X86_64,
        "x86" => CpuArch::X86,
        "aarch64" => CpuArch::Arm64,
        "arm" => CpuArch::Arm32,
        "riscv64" => CpuArch::RiscV64,
        _ => CpuArch::Unknown(0),
    }
}

/// Inspect a file on disk by parsing its binary headers/trailers.
pub fn inspect_file(path: &Path) -> io::Result<BinaryInfo> {
    let mut file = File::open(path)?;
    let file_size = file.metadata()?.len();

    let mut header = [0u8; 512];
    let n = file.read(&mut header)?;
    let head = &header[..n];

    let mut trailer = [0u8; 512];
    let has_trailer = if file_size >= 512 {
        file.seek(SeekFrom::End(-512))?;
        file.read_exact(&mut trailer).is_ok()
    } else {
        false
    };

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    // Special case: PE header offset may sit beyond first 512 bytes
    let pe_machine = if head.len() >= 64 && &head[0..2] == b"MZ" {
        let pe_offset = u32::from_le_bytes([head[60], head[61], head[62], head[63]]) as u64;
        if pe_offset + 6 <= file_size {
            let mut pe_sig = [0u8; 6];
            if file.seek(SeekFrom::Start(pe_offset)).is_ok() && file.read_exact(&mut pe_sig).is_ok()
            {
                if &pe_sig[0..4] == b"PE\0\0" {
                    Some(u16::from_le_bytes([pe_sig[4], pe_sig[5]]))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let (format, arch) = inspect_bytes(
        head,
        if has_trailer { Some(&trailer) } else { None },
        ext.as_deref(),
        pe_machine,
    );

    Ok(BinaryInfo {
        format,
        arch,
        file_size,
    })
}

/// Pure-byte binary header/trailer parser (unit-testable without disk I/O).
pub fn inspect_bytes(
    head: &[u8],
    trailer: Option<&[u8]>,
    ext: Option<&str>,
    pe_machine: Option<u16>,
) -> (BinaryFormat, CpuArch) {
    // 1. macOS UDIF DMG trailer ("koly" at start of final 512 bytes)
    if let Some(tr) = trailer {
        if tr.len() >= 4 && &tr[0..4] == b"koly" {
            return (BinaryFormat::MacOsDmg, CpuArch::Agnostic);
        }
    }

    // 2. Linux ELF & AppImage
    if head.len() >= 20 && &head[0..4] == b"\x7fELF" {
        let is_le = head[5] == 1;
        let machine = if is_le {
            u16::from_le_bytes([head[18], head[19]])
        } else {
            u16::from_be_bytes([head[18], head[19]])
        };
        let arch = match machine {
            0x3E => CpuArch::X86_64,
            0x03 => CpuArch::X86,
            0xB7 => CpuArch::Arm64,
            0x28 => CpuArch::Arm32,
            0xF3 => CpuArch::RiscV64,
            other => CpuArch::Unknown(other as u32),
        };
        let is_appimage =
            head.len() >= 11 && (&head[8..11] == b"AI\x02" || &head[8..11] == b"AI\x01");
        let fmt = if is_appimage {
            BinaryFormat::AppImage
        } else {
            BinaryFormat::LinuxElf
        };
        return (fmt, arch);
    }

    // 3. Windows PE (.exe / .dll)
    if head.len() >= 2 && &head[0..2] == b"MZ" {
        if let Some(m) = pe_machine {
            let arch = match m {
                0x8664 => CpuArch::X86_64,
                0x014C => CpuArch::X86,
                0xAA64 => CpuArch::Arm64,
                0x01C4 => CpuArch::Arm32,
                other => CpuArch::Unknown(other as u32),
            };
            return (BinaryFormat::WindowsPe, arch);
        }
        // Fallback if PE header wasn't pre-read (e.g., unit tests with inline PE header)
        if head.len() >= 64 {
            let pe_off = u32::from_le_bytes([head[60], head[61], head[62], head[63]]) as usize;
            if pe_off + 6 <= head.len() && &head[pe_off..pe_off + 4] == b"PE\0\0" {
                let m = u16::from_le_bytes([head[pe_off + 4], head[pe_off + 5]]);
                let arch = match m {
                    0x8664 => CpuArch::X86_64,
                    0x014C => CpuArch::X86,
                    0xAA64 => CpuArch::Arm64,
                    other => CpuArch::Unknown(other as u32),
                };
                return (BinaryFormat::WindowsPe, arch);
            }
        }
    }

    // 4. Windows Installer (.msi) — OLE2 Compound Binary
    if head.len() >= 8 && head[0..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        if ext == Some("msi") {
            return (BinaryFormat::WindowsMsi, CpuArch::Agnostic);
        }
    }

    // 5. macOS Mach-O (32/64-bit, big/little endian)
    if head.len() >= 8 {
        let magic = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        match magic {
            0xFEED_FACE | 0xFEED_FACF => {
                let cputype = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                return (BinaryFormat::MacOsMachO, macho_cputype(cputype));
            }
            0xCEFA_EDFE | 0xCFFA_EDFE => {
                let cputype = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
                return (BinaryFormat::MacOsMachO, macho_cputype(cputype));
            }
            // Mach-O Universal (Fat) binary (distinguished from Java class by nfat_arch <= 16)
            0xCAFE_BABE => {
                let nfat = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
                if nfat >= 1 && nfat <= 16 {
                    let mut archs = Vec::new();
                    for i in 0..nfat as usize {
                        let off = 8 + i * 20;
                        if off + 4 <= head.len() {
                            let ct = u32::from_be_bytes([
                                head[off],
                                head[off + 1],
                                head[off + 2],
                                head[off + 3],
                            ]);
                            archs.push(macho_cputype(ct));
                        }
                    }
                    return (BinaryFormat::MacOsUniversal, CpuArch::Multi(archs));
                }
            }
            _ => {}
        }
    }

    // 6. Android (.apk) & iOS (.ipa) ZIP-based mobile app bundles
    if head.len() >= 4 && &head[0..4] == b"PK\x03\x04" {
        if ext == Some("apk") || contains_subslice(head, b"AndroidManifest.xml") || contains_subslice(head, b"classes.dex") {
            return (BinaryFormat::AndroidApk, CpuArch::Agnostic);
        }
        if ext == Some("ipa") || contains_subslice(head, b"Payload/") {
            return (BinaryFormat::IosIpa, CpuArch::Arm64);
        }
    }

    // 7. Fallback DMG check by extension (e.g., raw HFS+/APFS or compressed DMG)
    if ext == Some("dmg") {
        return (BinaryFormat::MacOsDmg, CpuArch::Agnostic);
    }

    // 8. Executable script (#! shebang)
    if head.len() >= 2 && &head[0..2] == b"#!" {
        let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
        let interp = String::from_utf8_lossy(&head[2..line_end])
            .trim()
            .to_string();
        return (BinaryFormat::Script(interp), CpuArch::Agnostic);
    }

    (BinaryFormat::Unknown, CpuArch::Unknown(0))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn macho_cputype(cputype: u32) -> CpuArch {
    match cputype {
        0x0100_0007 => CpuArch::X86_64,
        0x0000_0007 => CpuArch::X86,
        0x0100_000C => CpuArch::Arm64,
        0x0000_000C => CpuArch::Arm32,
        other => CpuArch::Unknown(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_elf_x86_64_and_arm64() {
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[5] = 1; // little endian
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
        assert_eq!(
            inspect_bytes(&elf, None, None, None),
            (BinaryFormat::LinuxElf, CpuArch::X86_64)
        );

        elf[18..20].copy_from_slice(&0xB7u16.to_le_bytes());
        elf[8..11].copy_from_slice(b"AI\x02");
        assert_eq!(
            inspect_bytes(&elf, None, None, None),
            (BinaryFormat::AppImage, CpuArch::Arm64)
        );
    }

    #[test]
    fn detects_windows_pe_x86_64() {
        let mut pe = [0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(
            inspect_bytes(&pe, None, Some("exe"), None),
            (BinaryFormat::WindowsPe, CpuArch::X86_64)
        );
    }

    #[test]
    fn detects_windows_msi() {
        let msi = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0, 0];
        assert_eq!(
            inspect_bytes(&msi, None, Some("msi"), None),
            (BinaryFormat::WindowsMsi, CpuArch::Agnostic)
        );
    }

    #[test]
    fn detects_macos_macho_and_dmg() {
        let mut macho = [0u8; 16];
        macho[0..4].copy_from_slice(&0xCFFA_EDFEu32.to_be_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
        assert_eq!(
            inspect_bytes(&macho, None, None, None),
            (BinaryFormat::MacOsMachO, CpuArch::Arm64)
        );

        let mut trailer = [0u8; 512];
        trailer[0..4].copy_from_slice(b"koly");
        assert_eq!(
            inspect_bytes(&[0u8; 16], Some(&trailer), Some("dmg"), None),
            (BinaryFormat::MacOsDmg, CpuArch::Agnostic)
        );
    }

    #[test]
    fn detects_shebang_script() {
        let script = b"#!/usr/bin/env bash\necho hello\n";
        assert_eq!(
            inspect_bytes(script, None, Some("sh"), None),
            (
                BinaryFormat::Script("/usr/bin/env bash".to_string()),
                CpuArch::Agnostic
            )
        );
    }

    #[test]
    fn detects_android_apk_and_ios_ipa() {
        let mut apk = Vec::from(&b"PK\x03\x04\x14\x00\x00\x00"[..]);
        apk.extend_from_slice(b"AndroidManifest.xml");
        assert_eq!(
            inspect_bytes(&apk, None, Some("apk"), None),
            (BinaryFormat::AndroidApk, CpuArch::Agnostic)
        );

        let mut ipa = Vec::from(&b"PK\x03\x04\x14\x00\x00\x00"[..]);
        ipa.extend_from_slice(b"Payload/Demo.app/Info.plist");
        assert_eq!(
            inspect_bytes(&ipa, None, Some("ipa"), None),
            (BinaryFormat::IosIpa, CpuArch::Arm64)
        );
    }
}

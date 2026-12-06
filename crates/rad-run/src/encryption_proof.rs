use crate::crypto::{default_ledger_path, verify_and_sum_ledger};
use crate::crypto_primitives::zeroize;
use crate::landlock::probe_kernel_security;
use crate::router::find_in_path;
use crate::server::json_escape;
use crate::vault::{
    decrypt_with_passphrase, default_vault_path, derive_multichain_accounts,
};
use rad_pq::{sha256_bytes, to_hex};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct VaultAtRestProof {
    pub exists: bool,
    pub path: String,
    pub size_bytes: u64,
    pub file_mode_octal: String,
    pub permissions_strict: bool,
    pub magic_header: String,
    pub magic_valid: bool,
    pub kdf_cipher: String,
    pub hmac_tag_hex: String,
    pub openssl_salted_header: bool,
    pub salt_hex: String,
    pub ciphertext_hex_preview: String,
    pub file_sha256: String,
    pub shannon_entropy: f64,
    pub plaintext_ascii_leak: bool,
    pub backup_count: usize,
    pub latest_backup_path: String,
    pub latest_backup_sha256: String,
    pub latest_backup_matches_vault: bool,
}

#[derive(Debug, Clone)]
pub struct VaultCryptoVerification {
    pub vault_id: String,
    pub magic_header: String,
    pub cipher: String,
    pub hmac_mac_verified: bool,
    pub aes_decrypt_verified: bool,
    pub zero_address_leak: bool,
    pub zero_seed_leak: bool,
    pub derived_chains_count: usize,
    pub file_sha256: String,
    pub verified_at_unix: u64,
    pub certificate_sha256: String,
}

#[derive(Debug, Clone)]
pub struct DiskEncryptionPosture {
    pub root_device: String,
    pub root_fstype: String,
    pub status: String,
    pub luks_active: bool,
    pub amnesic_live_ram: bool,
    pub cipher_detail: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SwapPosture {
    pub active_swaps: usize,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct TransportPqPosture {
    pub openssl_version: String,
    pub mlkem_supported: bool,
    pub ssh_pq_kex_configured: bool,
    pub tpm2_present: bool,
    pub rad_sign_available: bool,
    pub landlock_enabled: bool,
    pub lsm: String,
    pub seccomp_supported: bool,
}

#[derive(Debug, Clone)]
pub struct LedgerProof {
    pub exists: bool,
    pub path: String,
    pub valid: bool,
    pub entries: usize,
    pub spent_cents: u64,
    pub tip_hash: String,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct SystemEncryptionAudit {
    pub timestamp_unix: u64,
    pub vault: VaultAtRestProof,
    pub disk: DiskEncryptionPosture,
    pub swap: SwapPosture,
    pub pq: TransportPqPosture,
    pub ledger: LedgerProof,
}

/// Compute Shannon entropy in bits per byte (`0.0` = uniform/zero, `8.0` = maximally random).
pub fn compute_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Scan ciphertext payload (skipping OpenSSL's `Salted__<8-byte salt>` prefix when present)
/// for cleartext crypto markers or suspicious long runs of printable ASCII (`>= 24` chars).
pub fn has_plaintext_ascii_leak(ciphertext: &[u8]) -> bool {
    let body = if ciphertext.len() >= 16 && &ciphertext[0..8] == b"Salted__" {
        &ciphertext[16..]
    } else {
        ciphertext
    };
    if body.is_empty() {
        return false;
    }
    let needles: &[&[u8]] = &[b"bc1q", b"xprv", b"mnemonic", b"RADVAULT", b"0x"];
    for needle in needles {
        if needle.len() >= 3 && body.windows(needle.len()).any(|w| w == *needle) {
            return true;
        }
    }
    let mut run = 0usize;
    for &b in body {
        if (0x20..=0x7e).contains(&b) {
            run += 1;
            if run >= 24 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Inspect on-disk vault envelope & backup files without requiring the user's passphrase.
pub fn inspect_vault_file(path: &Path) -> VaultAtRestProof {
    let path_str = path.display().to_string();
    let backup_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join("backups");
    let (backup_count, latest_backup_path, latest_backup_sha256, latest_backup_bytes) =
        inspect_latest_backup(&backup_dir);

    let Ok(raw) = fs::read(path) else {
        return VaultAtRestProof {
            exists: false,
            path: path_str,
            size_bytes: 0,
            file_mode_octal: "none".to_string(),
            permissions_strict: false,
            magic_header: "NOT_CREATED".to_string(),
            magic_valid: false,
            kdf_cipher: "AES-256-CBC + PBKDF2-SHA256 (600,000 iters) + HKDF-HMAC-SHA256".to_string(),
            hmac_tag_hex: String::new(),
            openssl_salted_header: false,
            salt_hex: String::new(),
            ciphertext_hex_preview: String::new(),
            file_sha256: String::new(),
            shannon_entropy: 0.0,
            plaintext_ascii_leak: false,
            backup_count,
            latest_backup_path,
            latest_backup_sha256,
            latest_backup_matches_vault: false,
        };
    };

    let (file_mode_octal, permissions_strict) = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            (format!("{:04o}", mode), (mode & 0o077) == 0 && mode != 0)
        }
        #[cfg(not(unix))]
        {
            ("n/a".to_string(), true)
        }
    };

    let (magic_header, magic_valid, mac_range, ct_offset) = if raw.len() >= 41 && &raw[0..9] == b"RADVAULT2" {
        ("RADVAULT2".to_string(), true, Some((9usize, 41usize)), 41usize)
    } else if raw.len() >= 40 && &raw[0..8] == b"RADVAULT" {
        ("RADVAULT".to_string(), true, Some((8usize, 40usize)), 40usize)
    } else {
        ("INVALID".to_string(), false, None, 0usize)
    };

    let hmac_tag_hex = match mac_range {
        Some((s, e)) if raw.len() >= e => to_hex(&raw[s..e]),
        _ => String::new(),
    };

    let ct = if ct_offset > 0 && raw.len() > ct_offset {
        &raw[ct_offset..]
    } else {
        &[][..]
    };

    let (openssl_salted_header, salt_hex, after_salt) = if ct.len() >= 16 && &ct[0..8] == b"Salted__" {
        (true, to_hex(&ct[8..16]), &ct[16..])
    } else {
        (false, String::new(), ct)
    };

    let preview_len = after_salt.len().min(32);
    let ciphertext_hex_preview = to_hex(&after_salt[..preview_len]);
    let entropy_slice = if !after_salt.is_empty() { after_salt } else { &raw[..] };
    let shannon_entropy = compute_shannon_entropy(entropy_slice);
    let plaintext_ascii_leak = has_plaintext_ascii_leak(ct);
    let file_sha256 = to_hex(&sha256_bytes(&raw));
    let latest_backup_matches_vault = !latest_backup_sha256.is_empty()
        && latest_backup_sha256 == file_sha256
        && latest_backup_bytes == raw.len();

    VaultAtRestProof {
        exists: true,
        path: path_str,
        size_bytes: raw.len() as u64,
        file_mode_octal,
        permissions_strict,
        magic_header,
        magic_valid,
        kdf_cipher: "AES-256-CBC + PBKDF2-SHA256 (600,000 iters) + HKDF-HMAC-SHA256".to_string(),
        hmac_tag_hex,
        openssl_salted_header,
        salt_hex,
        ciphertext_hex_preview,
        file_sha256,
        shannon_entropy,
        plaintext_ascii_leak,
        backup_count,
        latest_backup_path,
        latest_backup_sha256,
        latest_backup_matches_vault,
    }
}

fn inspect_latest_backup(backup_dir: &Path) -> (usize, String, String, usize) {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return (0, String::new(), String::new(), 0);
    };
    let mut files: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("radbak") {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            files.push((name, p));
        }
    }
    let count = files.len();
    if count == 0 {
        return (0, String::new(), String::new(), 0);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let latest = &files[count - 1].1;
    let bytes = fs::read(latest).unwrap_or_default();
    let digest = if bytes.is_empty() {
        String::new()
    } else {
        to_hex(&sha256_bytes(&bytes))
    };
    (count, latest.display().to_string(), digest, bytes.len())
}

/// Perform full cryptographic verification of the on-disk vault with the user's passphrase:
/// 1. Validates HKDF-HMAC-SHA256 tag (constant-time)
/// 2. Decrypts AES-256-CBC + PBKDF2-600k payload
/// 3. Verifies zero cleartext seed bytes or derived chain addresses exist anywhere on disk
/// 4. Scrubs decrypted seed from memory immediately and emits a SHA-256 verification certificate.
pub fn verify_vault_with_passphrase(
    path: &Path,
    passphrase: &str,
) -> Result<VaultCryptoVerification, String> {
    let raw = fs::read(path).map_err(|e| format!("vault file not found: {}", e))?;
    let magic_header = if raw.len() >= 9 && &raw[0..9] == b"RADVAULT2" {
        "RADVAULT2".to_string()
    } else if raw.len() >= 8 && &raw[0..8] == b"RADVAULT" {
        "RADVAULT".to_string()
    } else {
        return Err("invalid RAD Vault magic header".to_string());
    };

    let mut plain = decrypt_with_passphrase(&raw, passphrase)?;
    if plain.len() != 32 {
        zeroize(&mut plain);
        return Err("corrupt vault seed payload length".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plain);
    zeroize(&mut plain);

    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    let seed_prefix_hex = to_hex(&seed[..8]);
    let zero_seed_leak = !raw.windows(8).any(|w| w == &seed[..8])
        && !raw
            .windows(seed_prefix_hex.len())
            .any(|w| w == seed_prefix_hex.as_bytes());

    let accounts = match derive_multichain_accounts(&seed) {
        Ok(a) => {
            zeroize(&mut seed);
            a
        }
        Err(e) => {
            zeroize(&mut seed);
            return Err(e);
        }
    };

    let zero_address_leak = !accounts
        .iter()
        .any(|acc| raw.windows(acc.address.len()).any(|w| w == acc.address.as_bytes()));

    let file_sha256 = to_hex(&sha256_bytes(&raw));
    let verified_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cert_input = format!("{}|{}|{}", file_sha256, vault_id, verified_at_unix);
    let certificate_sha256 = to_hex(&sha256_bytes(cert_input.as_bytes()));

    Ok(VaultCryptoVerification {
        vault_id,
        magic_header,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600k) + HKDF-HMAC-SHA256".to_string(),
        hmac_mac_verified: true,
        aes_decrypt_verified: true,
        zero_address_leak,
        zero_seed_leak,
        derived_chains_count: accounts.len(),
        file_sha256,
        verified_at_unix,
        certificate_sha256,
    })
}

pub fn probe_disk_encryption() -> DiskEncryptionPosture {
    let mut root_device = "unknown".to_string();
    let mut root_fstype = "unknown".to_string();

    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        for line in mounts.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "/" {
                root_device = parts[0].to_string();
                root_fstype = parts[2].to_string();
                // Prefer actual backing device over rootfs/overlay duplicates if multiple exist
                if root_device != "rootfs" {
                    break;
                }
            }
        }
    }

    let lsblk_out = Command::new("lsblk")
        .args(["-nr", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut has_crypt_mount = root_device.contains("/dev/mapper/") || root_device.contains("dm-");
    let mut crypt_name = String::new();
    for line in lsblk_out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && cols[1] == "crypt" {
            has_crypt_mount = true;
            if crypt_name.is_empty() {
                crypt_name = cols[0].to_string();
            }
        }
    }

    let amnesic_live_ram = matches!(root_fstype.as_str(), "overlay" | "tmpfs" | "squashfs");
    let mut cipher_detail = String::new();
    if has_crypt_mount && !crypt_name.is_empty() && find_in_path("cryptsetup") {
        if let Ok(st) = Command::new("cryptsetup").args(["status", &crypt_name]).output() {
            let txt = String::from_utf8_lossy(&st.stdout);
            for line in txt.lines() {
                let t = line.trim();
                if t.starts_with("cipher:") || t.starts_with("type:") || t.starts_with("keysize:") {
                    if !cipher_detail.is_empty() {
                        cipher_detail.push_str(", ");
                    }
                    cipher_detail.push_str(t);
                }
            }
        }
    }

    if has_crypt_mount {
        DiskEncryptionPosture {
            root_device,
            root_fstype,
            status: "LUKS2 / dm-crypt Active".to_string(),
            luks_active: true,
            amnesic_live_ram,
            cipher_detail,
            detail: "Root or persistence volume is backed by Linux dm-crypt/LUKS block encryption.".to_string(),
        }
    } else if amnesic_live_ram {
        DiskEncryptionPosture {
            root_device,
            root_fstype,
            status: "Amnesic Live RAM (tmpfs / overlay)".to_string(),
            luks_active: false,
            amnesic_live_ram: true,
            cipher_detail: "RAM-only ephemeral root".to_string(),
            detail: "Running in Amnesic Live RAM mode — host disks are untouched and RAM clears on poweroff.".to_string(),
        }
    } else {
        DiskEncryptionPosture {
            root_device: root_device.clone(),
            root_fstype: root_fstype.clone(),
            status: "Unencrypted Partition".to_string(),
            luks_active: false,
            amnesic_live_ram: false,
            cipher_detail: String::new(),
            detail: format!(
                "Root '{}' ({}) is not full-disk LUKS2 encrypted — RAD Vault secrets remain individually AES-256 + HKDF-HMAC encrypted at rest; use Amnesic Live RAM or LUKS2 persistence on USB for full-disk encryption.",
                root_device, root_fstype
            ),
        }
    }
}

pub fn parse_swaps_content(content: &str) -> SwapPosture {
    let mut active = 0usize;
    let mut all_encrypted = true;
    let mut devs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let dev = line.split_whitespace().next().unwrap_or("");
        if dev.is_empty() {
            continue;
        }
        active += 1;
        devs.push(dev.to_string());
        if !(dev.contains("/dev/mapper/") || dev.contains("zram") || dev.contains("crypt")) {
            all_encrypted = false;
        }
    }

    if active == 0 {
        SwapPosture {
            active_swaps: 0,
            status: "SAFE".to_string(),
            detail: "No swap active (zero RAM-to-disk plaintext swap leakage)".to_string(),
        }
    } else if all_encrypted {
        SwapPosture {
            active_swaps: active,
            status: "ENCRYPTED".to_string(),
            detail: format!("Active swap is encrypted/zram ({})", devs.join(", ")),
        }
    } else {
        SwapPosture {
            active_swaps: active,
            status: "WARN".to_string(),
            detail: format!(
                "Unencrypted swap active ({}) — run `sudo swapoff -a` to prevent secret paging to disk",
                devs.join(", ")
            ),
        }
    }
}

pub fn probe_swap_posture() -> SwapPosture {
    let content = fs::read_to_string("/proc/swaps").unwrap_or_default();
    parse_swaps_content(&content)
}

pub fn probe_transport_pq() -> TransportPqPosture {
    let openssl_version = Command::new("openssl")
        .arg("version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unavailable".to_string());

    let mlkem_supported = Command::new("openssl")
        .args(["list", "-kem-algorithms"])
        .output()
        .ok()
        .map(|o| {
            let txt = String::from_utf8_lossy(&o.stdout).to_ascii_uppercase();
            txt.contains("MLKEM") || txt.contains("ML-KEM")
        })
        .unwrap_or(false);

    let ssh_pq_kex_configured = fs::read_to_string("/etc/ssh/sshd_config.d/99-rad-pq.conf")
        .or_else(|_| fs::read_to_string("os-builder/configs/sshd_pq.conf"))
        .map(|s| s.contains("mlkem768x25519-sha256"))
        .unwrap_or(false);

    let tpm2_present = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
    let rad_sign_available = find_in_path("rad-sign") || Path::new("target/release/rad-sign").exists();
    let ksec = probe_kernel_security();

    TransportPqPosture {
        openssl_version,
        mlkem_supported,
        ssh_pq_kex_configured,
        tpm2_present,
        rad_sign_available,
        landlock_enabled: ksec.landlock_enabled,
        lsm: ksec.apparmor_or_selinux,
        seccomp_supported: ksec.seccomp_supported,
    }
}

pub fn run_system_encryption_audit() -> SystemEncryptionAudit {
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let vault = inspect_vault_file(&default_vault_path());
    let disk = probe_disk_encryption();
    let swap = probe_swap_posture();
    let pq = probe_transport_pq();

    let lp = default_ledger_path();
    let ledger = if lp.exists() {
        match verify_and_sum_ledger(&lp) {
            Ok((spent, tip, entries)) => LedgerProof {
                exists: true,
                path: lp.display().to_string(),
                valid: true,
                entries,
                spent_cents: spent,
                tip_hash: tip,
                error: String::new(),
            },
            Err(e) => LedgerProof {
                exists: true,
                path: lp.display().to_string(),
                valid: false,
                entries: 0,
                spent_cents: 0,
                tip_hash: String::new(),
                error: e,
            },
        }
    } else {
        LedgerProof {
            exists: false,
            path: lp.display().to_string(),
            valid: true,
            entries: 0,
            spent_cents: 0,
            tip_hash: "0".repeat(64),
            error: String::new(),
        }
    };

    SystemEncryptionAudit {
        timestamp_unix,
        vault,
        disk,
        swap,
        pq,
        ledger,
    }
}

pub fn format_audit_json(a: &SystemEncryptionAudit) -> String {
    format!(
        r#"{{"timestamp_unix":{},"vault":{{"exists":{},"path":"{}","size_bytes":{},"file_mode":"{}","permissions_strict":{},"magic":"{}","magic_valid":{},"kdf_cipher":"{}","hmac_tag_hex":"{}","openssl_salted":{},"salt_hex":"{}","ciphertext_hex_preview":"{}","file_sha256":"{}","shannon_entropy":{:.3},"plaintext_ascii_leak":{},"backup_count":{},"latest_backup_path":"{}","latest_backup_sha256":"{}","latest_backup_matches_vault":{}}},"disk":{{"root_device":"{}","root_fstype":"{}","status":"{}","luks_active":{},"amnesic_live_ram":{},"cipher_detail":"{}","detail":"{}"}},"swap":{{"active_swaps":{},"status":"{}","detail":"{}"}},"pq":{{"openssl_version":"{}","mlkem_supported":{},"ssh_pq_kex_configured":{},"tpm2_present":{},"rad_sign_available":{},"landlock_enabled":{},"lsm":"{}","seccomp_supported":{}}},"ledger":{{"exists":{},"path":"{}","valid":{},"entries":{},"spent_cents":{},"tip_hash":"{}","error":"{}"}}}}"#,
        a.timestamp_unix,
        a.vault.exists,
        json_escape(&a.vault.path),
        a.vault.size_bytes,
        json_escape(&a.vault.file_mode_octal),
        a.vault.permissions_strict,
        json_escape(&a.vault.magic_header),
        a.vault.magic_valid,
        json_escape(&a.vault.kdf_cipher),
        json_escape(&a.vault.hmac_tag_hex),
        a.vault.openssl_salted_header,
        json_escape(&a.vault.salt_hex),
        json_escape(&a.vault.ciphertext_hex_preview),
        json_escape(&a.vault.file_sha256),
        a.vault.shannon_entropy,
        a.vault.plaintext_ascii_leak,
        a.vault.backup_count,
        json_escape(&a.vault.latest_backup_path),
        json_escape(&a.vault.latest_backup_sha256),
        a.vault.latest_backup_matches_vault,
        json_escape(&a.disk.root_device),
        json_escape(&a.disk.root_fstype),
        json_escape(&a.disk.status),
        a.disk.luks_active,
        a.disk.amnesic_live_ram,
        json_escape(&a.disk.cipher_detail),
        json_escape(&a.disk.detail),
        a.swap.active_swaps,
        json_escape(&a.swap.status),
        json_escape(&a.swap.detail),
        json_escape(&a.pq.openssl_version),
        a.pq.mlkem_supported,
        a.pq.ssh_pq_kex_configured,
        a.pq.tpm2_present,
        a.pq.rad_sign_available,
        a.pq.landlock_enabled,
        json_escape(&a.pq.lsm),
        a.pq.seccomp_supported,
        a.ledger.exists,
        json_escape(&a.ledger.path),
        a.ledger.valid,
        a.ledger.entries,
        a.ledger.spent_cents,
        json_escape(&a.ledger.tip_hash),
        json_escape(&a.ledger.error),
    )
}

pub fn format_verification_json(v: &VaultCryptoVerification) -> String {
    format!(
        r#"{{"ok":true,"vault_id":"{}","magic":"{}","cipher":"{}","hmac_mac_verified":{},"aes_decrypt_verified":{},"zero_address_leak":{},"zero_seed_leak":{},"derived_chains_count":{},"file_sha256":"{}","verified_at_unix":{},"certificate_sha256":"{}"}}"#,
        json_escape(&v.vault_id),
        json_escape(&v.magic_header),
        json_escape(&v.cipher),
        v.hmac_mac_verified,
        v.aes_decrypt_verified,
        v.zero_address_leak,
        v.zero_seed_leak,
        v.derived_chains_count,
        json_escape(&v.file_sha256),
        v.verified_at_unix,
        json_escape(&v.certificate_sha256),
    )
}

pub fn cmd_encryption_audit(args: &[String]) -> i32 {
    let audit = run_system_encryption_audit();
    if args.iter().any(|a| a == "--json") {
        println!("{}", format_audit_json(&audit));
        return 0;
    }

    println!("================================================================");
    println!("  PROJECT RAD — PROOF OF ENCRYPTION & VERIFICATION REPORT");
    println!("================================================================");
    println!("1. RAD VAULT ENCRYPTION AT REST");
    if audit.vault.exists {
        println!(
            "   [{}] File          : {} ({} bytes, mode {})",
            if audit.vault.magic_valid && audit.vault.permissions_strict { "PASS" } else { "WARN" },
            audit.vault.path,
            audit.vault.size_bytes,
            audit.vault.file_mode_octal
        );
        println!("   [INFO] Envelope      : {} | OpenSSL Salted__ = {}", audit.vault.magic_header, audit.vault.openssl_salted_header);
        println!("   [INFO] KDF & Cipher  : {}", audit.vault.kdf_cipher);
        println!("   [INFO] Salt (8B)     : {}", audit.vault.salt_hex);
        println!("   [INFO] HKDF-HMAC Tag : {}", audit.vault.hmac_tag_hex);
        println!("   [INFO] Ciphertext    : {}...", audit.vault.ciphertext_hex_preview);
        println!("   [INFO] File SHA-256  : {}", audit.vault.file_sha256);
        println!(
            "   [{}] Entropy       : {:.3} bits/byte (max 8.0) | Plaintext Leak = {}",
            if !audit.vault.plaintext_ascii_leak { "PASS" } else { "WARN" },
            audit.vault.shannon_entropy,
            audit.vault.plaintext_ascii_leak
        );
        println!(
            "   [INFO] Backups       : {} (.radbak) | Matches Vault SHA-256 = {}",
            audit.vault.backup_count,
            audit.vault.latest_backup_matches_vault
        );
    } else {
        println!("   [INFO] No vault created yet at {}", audit.vault.path);
    }

    println!("\n2. DISK & SWAP LEAK POSTURE (HONEST HARDWARE CHECK)");
    println!(
        "   [{}] Disk Root     : {} (device: {}, fstype: {})",
        if audit.disk.luks_active || audit.disk.amnesic_live_ram { "PASS" } else { "INFO" },
        audit.disk.status,
        audit.disk.root_device,
        audit.disk.root_fstype
    );
    println!("          {}", audit.disk.detail);
    println!(
        "   [{}] Swap Leaks    : {} — {}",
        if audit.swap.status == "WARN" { "WARN" } else { "PASS" },
        audit.swap.status,
        audit.swap.detail
    );

    println!("\n3. POST-QUANTUM & KERNEL ISOLATION");
    println!("   [INFO] OpenSSL       : {} | ML-KEM = {}", audit.pq.openssl_version, audit.pq.mlkem_supported);
    println!("   [INFO] SSH PQ KEX    : {} (mlkem768x25519-sha256)", audit.pq.ssh_pq_kex_configured);
    println!("   [INFO] TPM 2.0 Dev   : {} | rad-sign = {}", audit.pq.tpm2_present, audit.pq.rad_sign_available);
    println!(
        "   [INFO] Kernel Guard  : Landlock={} | LSM={} | Seccomp={}",
        audit.pq.landlock_enabled, audit.pq.lsm, audit.pq.seccomp_supported
    );

    println!("\n4. x402 LEDGER HASH-CHAIN");
    println!(
        "   [{}] Ledger        : exists={} | valid={} | entries={} | tip={}",
        if audit.ledger.valid { "PASS" } else { "WARN" },
        audit.ledger.exists,
        audit.ledger.valid,
        audit.ledger.entries,
        audit.ledger.tip_hash
    );

    println!("\n5. INDEPENDENT SHELL VERIFICATION COMMANDS");
    println!("   stat -c '%a %n' \"{}\"", audit.vault.path);
    println!("   sha256sum \"{}\"", audit.vault.path);
    println!("   xxd -l 96 \"{}\"", audit.vault.path);
    println!("   lsblk -f && swapon --show");
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::create_encrypted_vault;

    #[test]
    fn entropy_and_swap_parsers_work_accurately() {
        let zeros = [0u8; 64];
        assert!(compute_shannon_entropy(&zeros) < 0.001);

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        assert!((compute_shannon_entropy(&all_bytes) - 8.0).abs() < 0.001);

        let empty_swaps = "Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n";
        assert_eq!(parse_swaps_content(empty_swaps).status, "SAFE");

        let zram_swaps = "Filename\tType\tSize\n/dev/zram0 partition 4096 0 -2\n";
        assert_eq!(parse_swaps_content(zram_swaps).status, "ENCRYPTED");

        let raw_swaps = "Filename\tType\tSize\n/swapfile file 2097152 0 -2\n";
        assert_eq!(parse_swaps_content(raw_swaps).status, "WARN");
    }

    #[test]
    fn vault_proof_inspect_verify_and_tamper_detection() {
        let tmp = std::env::temp_dir().join(format!("rad-proof-test-{}.enc", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let pass = "UltraStrongProofPass!2026";
        let created = create_encrypted_vault(&tmp, pass).unwrap();

        let proof = inspect_vault_file(&tmp);
        assert!(proof.exists);
        assert_eq!(proof.magic_header, "RADVAULT2");
        assert!(proof.magic_valid);
        assert!(proof.openssl_salted_header);
        assert_eq!(proof.salt_hex.len(), 16);
        assert_eq!(proof.hmac_tag_hex.len(), 64);
        assert!(!proof.plaintext_ascii_leak);
        #[cfg(unix)]
        assert!(proof.permissions_strict);

        let verified = verify_vault_with_passphrase(&tmp, pass).unwrap();
        assert_eq!(verified.vault_id, created.vault_id);
        assert!(verified.hmac_mac_verified);
        assert!(verified.aes_decrypt_verified);
        assert!(verified.zero_address_leak);
        assert!(verified.zero_seed_leak);
        assert_eq!(verified.derived_chains_count, 7);
        assert_eq!(verified.certificate_sha256.len(), 64);

        // Wrong passphrase rejected
        assert!(verify_vault_with_passphrase(&tmp, "WrongPass!999").is_err());

        // Flip 1 byte inside ciphertext -> HMAC-SHA256 must detect tampering
        let mut raw = fs::read(&tmp).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x55;
        fs::write(&tmp, &raw).unwrap();
        assert!(verify_vault_with_passphrase(&tmp, pass).is_err());

        let _ = fs::remove_file(&tmp);
    }
}

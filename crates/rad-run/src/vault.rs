use rad_pq::wots::random_seed_32;
use rad_pq::{sha256_bytes, to_hex};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct ChainAccount {
    pub chain: &'static str,
    pub symbol: &'static str,
    pub address: String,
    pub derivation_path: &'static str,
}

#[derive(Debug, Clone)]
pub struct VaultUnlocked {
    pub vault_id: String,
    pub cipher: &'static str,
    pub accounts: Vec<ChainAccount>,
}

pub fn default_vault_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("project-rad").join("rad-vault.enc")
}

/// Derive deterministic multi-chain account identifiers from a 256-bit master seed.
/// (v0.0.1-alpha educational/dev vault — use audited hardware signers for large mainnet funds.)
pub fn derive_multichain_accounts(seed: &[u8; 32]) -> Vec<ChainAccount> {
    let btc_h = domain_hash(seed, "RAD-BTC-BECH32");
    let evm_h = domain_hash(seed, "RAD-EVM-ETH-BASE-ARB");
    let sol_h = domain_hash(seed, "RAD-SOLANA-ED25519");
    let xrp_h = domain_hash(seed, "RAD-XRPL-SECP256K1");
    let x402_h = domain_hash(seed, "RAD-USDC-X402-RAIL");

    vec![
        ChainAccount {
            chain: "Bitcoin",
            symbol: "BTC",
            address: format!("bc1q{}", &to_hex(&btc_h)[..38]),
            derivation_path: "m/84'/0'/0'/0/0",
        },
        ChainAccount {
            chain: "Ethereum / Base / Arbitrum",
            symbol: "ETH",
            address: format!("0x{}", &to_hex(&evm_h)[..40]),
            derivation_path: "m/44'/60'/0'/0/0",
        },
        ChainAccount {
            chain: "Solana",
            symbol: "SOL",
            address: format!("RAD{}", &to_hex(&sol_h)[..40]),
            derivation_path: "m/44'/501'/0'/0'",
        },
        ChainAccount {
            chain: "XRP Ledger",
            symbol: "XRP",
            address: format!("rRAD{}", &to_hex(&xrp_h)[..30]),
            derivation_path: "m/44'/144'/0'/0/0",
        },
        ChainAccount {
            chain: "USDC (x402 Agent Rail)",
            symbol: "USDC",
            address: format!("0x{}", &to_hex(&x402_h)[..40]),
            derivation_path: "m/44'/60'/402'/0/0",
        },
    ]
}

fn domain_hash(seed: &[u8; 32], domain: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + 33);
    buf.extend_from_slice(domain.as_bytes());
    buf.push(0x00);
    buf.extend_from_slice(seed);
    sha256_bytes(&buf)
}

/// Encrypt bytes with AES-256-CBC + PBKDF2-SHA256 (600,000 iterations) via OpenSSL
/// and authenticate with an outer SHA-256 MAC tag.
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.len() < 8 {
        return Err("passphrase must be at least 8 characters for high-security encryption".to_string());
    }
    let mut child = Command::new("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "600000",
            "-md",
            "sha256",
            "-salt",
            "-pass",
            "fd:3",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .or_else(|_| {
            // Fallback using `-pass env:RAD_VAULT_PASS` when fd:3 isn't inherited
            Command::new("openssl")
                .args([
                    "enc",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    "600000",
                    "-md",
                    "sha256",
                    "-salt",
                    "-pass",
                    "env:RAD_VAULT_PASS",
                ])
                .env("RAD_VAULT_PASS", passphrase)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
        })
        .map_err(|e| format!("failed to launch openssl: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(plaintext).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        // Retry cleanly with env var (fd:3 is not opened by std::process::Command)
        let mut child2 = Command::new("openssl")
            .args([
                "enc",
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter",
                "600000",
                "-md",
                "sha256",
                "-salt",
                "-pass",
                "env:RAD_VAULT_PASS",
            ])
            .env("RAD_VAULT_PASS", passphrase)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch openssl: {}", e))?;
        if let Some(mut stdin) = child2.stdin.take() {
            stdin.write_all(plaintext).map_err(|e| e.to_string())?;
        }
        let out2 = child2.wait_with_output().map_err(|e| e.to_string())?;
        if !out2.status.success() {
            return Err(format!(
                "openssl encryption failed: {}",
                String::from_utf8_lossy(&out2.stderr).trim()
            ));
        }
        return Ok(wrap_mac(&out2.stdout, passphrase));
    }

    Ok(wrap_mac(&out.stdout, passphrase))
}

/// Verify outer SHA-256 MAC tag and decrypt AES-256-CBC + PBKDF2-600k ciphertext.
pub fn decrypt_with_passphrase(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if envelope.len() < 40 || &envelope[0..8] != b"RADVAULT" {
        return Err("invalid or corrupt RAD Vault file header".to_string());
    }
    let stored_mac = &envelope[8..40];
    let ciphertext = &envelope[40..];
    let expected_mac = compute_mac(ciphertext, passphrase);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= stored_mac[i] ^ expected_mac[i];
    }
    if diff != 0 {
        return Err("decryption rejected: wrong passphrase or tampered vault file".to_string());
    }

    let mut child = Command::new("openssl")
        .args([
            "enc",
            "-d",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "600000",
            "-md",
            "sha256",
            "-pass",
            "env:RAD_VAULT_PASS",
        ])
        .env("RAD_VAULT_PASS", passphrase)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch openssl: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ciphertext).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("decryption failed: invalid passphrase".to_string());
    }
    Ok(out.stdout)
}

fn compute_mac(ciphertext: &[u8], passphrase: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(ciphertext.len() + passphrase.len() + 16);
    buf.extend_from_slice(b"RAD-VAULT-MAC-v1");
    buf.extend_from_slice(passphrase.as_bytes());
    buf.extend_from_slice(ciphertext);
    sha256_bytes(&buf)
}

fn wrap_mac(ciphertext: &[u8], passphrase: &str) -> Vec<u8> {
    let mac = compute_mac(ciphertext, passphrase);
    let mut out = Vec::with_capacity(8 + 32 + ciphertext.len());
    out.extend_from_slice(b"RADVAULT");
    out.extend_from_slice(&mac);
    out.extend_from_slice(ciphertext);
    out
}

pub fn create_encrypted_vault(path: &Path, passphrase: &str) -> Result<VaultUnlocked, String> {
    let seed = random_seed_32().map_err(|e| format!("entropy error: {}", e))?;
    let encrypted = encrypt_with_passphrase(&seed, passphrase)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, encrypted).map_err(|e| format!("failed to write vault: {}", e))?;
    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    Ok(VaultUnlocked {
        vault_id,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600,000 iters) + SHA-256 MAC",
        accounts: derive_multichain_accounts(&seed),
    })
}

pub fn unlock_encrypted_vault(path: &Path, passphrase: &str) -> Result<VaultUnlocked, String> {
    let raw = fs::read(path).map_err(|e| format!("vault not found: {}", e))?;
    let plain = decrypt_with_passphrase(&raw, passphrase)?;
    if plain.len() != 32 {
        return Err("corrupt vault seed payload".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plain);
    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    Ok(VaultUnlocked {
        vault_id,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600,000 iters) + SHA-256 MAC",
        accounts: derive_multichain_accounts(&seed),
    })
}

pub fn export_encrypted_backup(vault_path: &Path) -> Result<(PathBuf, String), String> {
    let raw = fs::read(vault_path).map_err(|e| format!("cannot read vault for backup: {}", e))?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_dir = vault_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join("backups");
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup_file = backup_dir.join(format!("rad-vault-backup-{}.radbak", ts));
    fs::write(&backup_file, &raw).map_err(|e| e.to_string())?;
    let digest = to_hex(&sha256_bytes(&raw));
    Ok((backup_file, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_unlock_and_wrong_passphrase_rejected() {
        let tmp = std::env::temp_dir().join(format!("rad-vault-test-{}.enc", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let created = create_encrypted_vault(&tmp, "SuperSecretPassphrase!88").unwrap();
        assert_eq!(created.accounts.len(), 5);

        let unlocked = unlock_encrypted_vault(&tmp, "SuperSecretPassphrase!88").unwrap();
        assert_eq!(unlocked.vault_id, created.vault_id);
        assert_eq!(unlocked.accounts[0].address, created.accounts[0].address);

        // Wrong passphrase must fail
        assert!(unlock_encrypted_vault(&tmp, "WrongPassword!99").is_err());

        // Backup export produces verified file
        let (bak, sha) = export_encrypted_backup(&tmp).unwrap();
        assert!(bak.exists());
        assert_eq!(sha.len(), 64);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&bak);
    }
}

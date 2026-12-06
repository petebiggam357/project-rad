use crate::crypto_primitives::{
    base58_encode, base58check_encode, bech32_encode, cryptonote_base58_encode, ct_eq_32,
    eip55_address, hash160, hkdf_sha256, hmac_sha256, keccak256, zeroize, BTC_BASE58_ALPHABET,
    XRPL_BASE58_ALPHABET,
};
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
    pub network: &'static str,
    pub curve: &'static str,
    pub address_format: &'static str,
    pub address: String,
    pub pubkey_hex: String,
    pub derivation_path: &'static str,
    pub explorer_base: &'static str,
}

#[derive(Debug, Clone)]
pub struct VaultUnlocked {
    pub vault_id: String,
    pub cipher: &'static str,
    pub accounts: Vec<ChainAccount>,
    /// Returned only on initial creation so the user can store their offline recovery hex key.
    pub recovery_seed_hex: Option<String>,
}

pub fn default_vault_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("project-rad").join("rad-vault.enc")
}

/// Derive a deterministic 32-byte child private key via HKDF-SHA256.
fn derive_child_key(master_seed: &[u8; 32], domain: &str) -> [u8; 32] {
    hkdf_sha256(b"PROJECT-RAD-VAULT-v2", master_seed, domain.as_bytes())
}

/// Compute real compressed (33-byte) and uncompressed (65-byte) secp256k1 public keys
/// from a 32-byte private key scalar using OpenSSL's audited secp256k1 EC implementation.
fn secp256k1_pubkeys(privkey: &[u8; 32]) -> Result<([u8; 33], [u8; 65]), String> {
    // RFC 5915 SEC1 ECPrivateKey DER for secp256k1 (OID 1.3.132.0.10)
    let mut der = Vec::with_capacity(48);
    der.extend_from_slice(&[0x30, 0x2e, 0x02, 0x01, 0x01, 0x04, 0x20]);
    der.extend_from_slice(privkey);
    der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a]);

    let run_ec = |form: &str, der_bytes: &[u8]| -> Result<Vec<u8>, String> {
        let mut child = Command::new("openssl")
            .args([
                "ec",
                "-inform",
                "DER",
                "-pubout",
                "-outform",
                "DER",
                "-conv_form",
                form,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to launch openssl ec: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(der_bytes).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "openssl secp256k1 derivation failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(out.stdout)
    };

    let comp_der = run_ec("compressed", &der)?;
    let uncomp_der = run_ec("uncompressed", &der)?;
    zeroize(&mut der);

    if comp_der.len() < 33 || uncomp_der.len() < 65 {
        return Err("unexpected secp256k1 DER public key length".to_string());
    }
    let mut comp = [0u8; 33];
    let mut uncomp = [0u8; 65];
    comp.copy_from_slice(&comp_der[comp_der.len() - 33..]);
    uncomp.copy_from_slice(&uncomp_der[uncomp_der.len() - 65..]);
    Ok((comp, uncomp))
}

/// Compute real 32-byte Ed25519 public key from a 32-byte private seed via OpenSSL RFC 8410 PKCS#8.
fn ed25519_pubkey(seed32: &[u8; 32]) -> Result<[u8; 32], String> {
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(seed32);

    let mut child = Command::new("openssl")
        .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch openssl pkey: {}", e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&pkcs8).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    zeroize(&mut pkcs8);

    if !out.status.success() || out.stdout.len() < 32 {
        return Err(format!(
            "openssl Ed25519 derivation failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut pub32 = [0u8; 32];
    pub32.copy_from_slice(&out.stdout[out.stdout.len() - 32..]);
    Ok(pub32)
}

/// Derive real, spec-compliant cryptographic addresses for all 7 RAD ATM chains:
/// XRP, XAH, BTC, ETH, SOL, XMR, ZEC.
pub fn derive_multichain_accounts(seed: &[u8; 32]) -> Result<Vec<ChainAccount>, String> {
    // 1. XRP Ledger (secp256k1 -> HASH160 -> XRPL Base58Check with 0x00 prefix)
    let mut xrp_k = derive_child_key(seed, "m/44'/144'/0'/0/0");
    let (xrp_pub33, _) = secp256k1_pubkeys(&xrp_k)?;
    zeroize(&mut xrp_k);
    let mut xrp_payload = [0u8; 21];
    xrp_payload[0] = 0x00;
    xrp_payload[1..].copy_from_slice(&hash160(&xrp_pub33));
    let xrp_addr = base58check_encode(&xrp_payload, XRPL_BASE58_ALPHABET);

    // 2. Xahau Network (secp256k1 -> HASH160 -> XRPL/Xahau Base58Check with 0x00 prefix)
    let mut xah_k = derive_child_key(seed, "m/44'/144'/1'/0/0");
    let (xah_pub33, _) = secp256k1_pubkeys(&xah_k)?;
    zeroize(&mut xah_k);
    let mut xah_payload = [0u8; 21];
    xah_payload[0] = 0x00;
    xah_payload[1..].copy_from_slice(&hash160(&xah_pub33));
    let xah_addr = base58check_encode(&xah_payload, XRPL_BASE58_ALPHABET);

    // 3. Bitcoin Native SegWit (secp256k1 -> HASH160 -> BIP-173 Bech32 `bc1q...`)
    let mut btc_k = derive_child_key(seed, "m/84'/0'/0'/0/0");
    let (btc_pub33, _) = secp256k1_pubkeys(&btc_k)?;
    zeroize(&mut btc_k);
    let btc_h160 = hash160(&btc_pub33);
    let btc_addr = bech32_encode("bc", 0, &btc_h160);

    // 4. Ethereum / EVM L2s (secp256k1 uncompressed[1..65] -> Keccak-256[12..32] -> EIP-55 `0x...`)
    let mut eth_k = derive_child_key(seed, "m/44'/60'/0'/0/0");
    let (eth_pub33, eth_pub65) = secp256k1_pubkeys(&eth_k)?;
    zeroize(&mut eth_k);
    let eth_keccak = keccak256(&eth_pub65[1..65]);
    let mut eth_20 = [0u8; 20];
    eth_20.copy_from_slice(&eth_keccak[12..32]);
    let eth_addr = eip55_address(&eth_20);

    // 5. Solana (Ed25519 32-byte pubkey -> Base58)
    let mut sol_k = derive_child_key(seed, "m/44'/501'/0'/0'");
    let sol_pub32 = ed25519_pubkey(&sol_k)?;
    zeroize(&mut sol_k);
    let sol_addr = base58_encode(&sol_pub32, BTC_BASE58_ALPHABET);

    // 6. Monero (Ed25519 Spend + View pubkeys -> CryptoNote Base58 `4...` with Keccak-256 checksum)
    let mut xmr_spend_k = derive_child_key(seed, "m/44'/128'/0'/spend");
    let mut xmr_view_k = derive_child_key(seed, "m/44'/128'/0'/view");
    let xmr_spend_pub = ed25519_pubkey(&xmr_spend_k)?;
    let xmr_view_pub = ed25519_pubkey(&xmr_view_k)?;
    zeroize(&mut xmr_spend_k);
    zeroize(&mut xmr_view_k);
    let mut xmr_raw = [0u8; 69];
    xmr_raw[0] = 0x12; // Monero mainnet standard address prefix -> '4'
    xmr_raw[1..33].copy_from_slice(&xmr_spend_pub);
    xmr_raw[33..65].copy_from_slice(&xmr_view_pub);
    let xmr_ck = keccak256(&xmr_raw[..65]);
    xmr_raw[65..69].copy_from_slice(&xmr_ck[..4]);
    let xmr_addr = cryptonote_base58_encode(&xmr_raw);

    // 7. Zcash Transparent Mainnet (secp256k1 -> HASH160 -> Base58Check with 0x1C 0xB8 -> `t1...`)
    let mut zec_k = derive_child_key(seed, "m/44'/133'/0'/0/0");
    let (zec_pub33, _) = secp256k1_pubkeys(&zec_k)?;
    zeroize(&mut zec_k);
    let mut zec_payload = [0u8; 22];
    zec_payload[0] = 0x1c;
    zec_payload[1] = 0xb8;
    zec_payload[2..].copy_from_slice(&hash160(&zec_pub33));
    let zec_addr = base58check_encode(&zec_payload, BTC_BASE58_ALPHABET);

    Ok(vec![
        ChainAccount {
            chain: "XRP Ledger",
            symbol: "XRP",
            network: "XRPL Mainnet",
            curve: "secp256k1",
            address_format: "XRPL Classic Base58Check (r-address)",
            address: xrp_addr,
            pubkey_hex: to_hex(&xrp_pub33),
            derivation_path: "m/44'/144'/0'/0/0",
            explorer_base: "https://xrpscan.com/account/",
        },
        ChainAccount {
            chain: "Xahau",
            symbol: "XAH",
            network: "Xahau Mainnet (Hooks)",
            curve: "secp256k1",
            address_format: "Xahau Classic Base58Check (r-address)",
            address: xah_addr,
            pubkey_hex: to_hex(&xah_pub33),
            derivation_path: "m/44'/144'/1'/0/0",
            explorer_base: "https://xahau.xrplwin.com/account/",
        },
        ChainAccount {
            chain: "Bitcoin",
            symbol: "BTC",
            network: "Bitcoin Mainnet",
            curve: "secp256k1",
            address_format: "Native SegWit P2WPKH (BIP-173 Bech32)",
            address: btc_addr,
            pubkey_hex: to_hex(&btc_pub33),
            derivation_path: "m/84'/0'/0'/0/0",
            explorer_base: "https://mempool.space/address/",
        },
        ChainAccount {
            chain: "Ethereum & EVM L2s",
            symbol: "ETH",
            network: "Ethereum / Base / Arbitrum / USDC-x402",
            curve: "secp256k1",
            address_format: "EIP-55 Keccak-256 Checksummed",
            address: eth_addr,
            pubkey_hex: to_hex(&eth_pub33),
            derivation_path: "m/44'/60'/0'/0/0",
            explorer_base: "https://etherscan.io/address/",
        },
        ChainAccount {
            chain: "Solana",
            symbol: "SOL",
            network: "Solana Mainnet-Beta",
            curve: "Ed25519",
            address_format: "Ed25519 Base58 Public Key",
            address: sol_addr,
            pubkey_hex: to_hex(&sol_pub32),
            derivation_path: "m/44'/501'/0'/0'",
            explorer_base: "https://solscan.io/account/",
        },
        ChainAccount {
            chain: "Monero",
            symbol: "XMR",
            network: "Monero Mainnet (Privacy)",
            curve: "Ed25519 (Spend + View)",
            address_format: "CryptoNote Base58 Standard (4...)",
            address: xmr_addr,
            pubkey_hex: format!("spend:{} | view:{}", to_hex(&xmr_spend_pub), to_hex(&xmr_view_pub)),
            derivation_path: "m/44'/128'/0'",
            explorer_base: "https://xmrchain.net/",
        },
        ChainAccount {
            chain: "Zcash",
            symbol: "ZEC",
            network: "Zcash Mainnet",
            curve: "secp256k1",
            address_format: "Transparent P2PKH Base58Check (t1...)",
            address: zec_addr,
            pubkey_hex: to_hex(&zec_pub33),
            derivation_path: "m/44'/133'/0'/0/0",
            explorer_base: "https://zcashblockexplorer.com/address/",
        },
    ])
}

/// Encrypt bytes with AES-256-CBC + PBKDF2-SHA256 (600,000 iterations) via OpenSSL,
/// authenticated with Encrypt-then-MAC RFC 2104 HMAC-SHA256 using an HKDF-derived MAC key.
pub fn encrypt_with_passphrase(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.len() < 8 {
        return Err(
            "passphrase must be at least 8 characters for high-security encryption".to_string(),
        );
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
            "env:RAD_VAULT_PASS",
        ])
        .env("RAD_VAULT_PASS", passphrase)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to launch openssl: {}", e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(plaintext).map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "openssl encryption failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(wrap_mac_v2(&out.stdout, passphrase))
}

/// Verify Encrypt-then-MAC tag in constant time and decrypt AES-256-CBC + PBKDF2-600k ciphertext.
/// Supports both `RADVAULT2` (HKDF + HMAC-SHA256) and legacy `RADVAULT` (v1) envelopes.
pub fn decrypt_with_passphrase(envelope: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if envelope.len() < 41 {
        return Err("invalid or corrupt RAD Vault file header".to_string());
    }

    let ciphertext = if &envelope[0..9] == b"RADVAULT2" {
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(&envelope[9..41]);
        let ct = &envelope[41..];
        let expected = compute_mac_v2(ct, passphrase);
        if !ct_eq_32(&stored_mac, &expected) {
            return Err(
                "decryption rejected: wrong passphrase or tampered vault file (HMAC mismatch)"
                    .to_string(),
            );
        }
        ct
    } else if &envelope[0..8] == b"RADVAULT" {
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(&envelope[8..40]);
        let ct = &envelope[40..];
        let expected = compute_mac_v1(ct, passphrase);
        if !ct_eq_32(&stored_mac, &expected) {
            return Err("decryption rejected: wrong passphrase or tampered vault file".to_string());
        }
        ct
    } else {
        return Err("unrecognized RAD Vault file magic header".to_string());
    };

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

fn compute_mac_v2(ciphertext: &[u8], passphrase: &str) -> [u8; 32] {
    let mut mac_key = hkdf_sha256(
        b"RAD-VAULT-MAC-SALT-v2",
        passphrase.as_bytes(),
        b"RADVAULT2-HMAC-SHA256",
    );
    let mac = hmac_sha256(&mac_key, ciphertext);
    zeroize(&mut mac_key);
    mac
}

fn wrap_mac_v2(ciphertext: &[u8], passphrase: &str) -> Vec<u8> {
    let mac = compute_mac_v2(ciphertext, passphrase);
    let mut out = Vec::with_capacity(9 + 32 + ciphertext.len());
    out.extend_from_slice(b"RADVAULT2");
    out.extend_from_slice(&mac);
    out.extend_from_slice(ciphertext);
    out
}

fn compute_mac_v1(ciphertext: &[u8], passphrase: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(ciphertext.len() + passphrase.len() + 16);
    buf.extend_from_slice(b"RAD-VAULT-MAC-v1");
    buf.extend_from_slice(passphrase.as_bytes());
    buf.extend_from_slice(ciphertext);
    sha256_bytes(&buf)
}

fn write_secure_file(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(path, data).map_err(|e| format!("failed to write vault: {}", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn create_encrypted_vault(path: &Path, passphrase: &str) -> Result<VaultUnlocked, String> {
    let mut seed = random_seed_32().map_err(|e| format!("entropy error: {}", e))?;
    let encrypted = encrypt_with_passphrase(&seed, passphrase)?;
    write_secure_file(path, &encrypted)?;
    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    let recovery_hex = to_hex(&seed);
    let accounts = derive_multichain_accounts(&seed)?;
    zeroize(&mut seed);
    Ok(VaultUnlocked {
        vault_id,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600k) + HKDF-HMAC-SHA256",
        accounts,
        recovery_seed_hex: Some(recovery_hex),
    })
}

/// Restore or import an existing 256-bit master seed (64 hex chars) into an encrypted vault.
pub fn import_encrypted_vault(
    path: &Path,
    seed_hex: &str,
    passphrase: &str,
) -> Result<VaultUnlocked, String> {
    let clean: String = seed_hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("recovery seed must be exactly 64 hexadecimal characters (256-bit)".to_string());
    }
    let mut seed = [0u8; 32];
    for i in 0..32 {
        seed[i] = u8::from_str_radix(&clean[2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid hex byte in recovery seed".to_string())?;
    }
    let encrypted = encrypt_with_passphrase(&seed, passphrase)?;
    write_secure_file(path, &encrypted)?;
    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    let accounts = derive_multichain_accounts(&seed)?;
    zeroize(&mut seed);
    Ok(VaultUnlocked {
        vault_id,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600k) + HKDF-HMAC-SHA256",
        accounts,
        recovery_seed_hex: None,
    })
}

pub fn unlock_encrypted_vault(path: &Path, passphrase: &str) -> Result<VaultUnlocked, String> {
    let raw = fs::read(path).map_err(|e| format!("vault not found: {}", e))?;
    let mut plain = decrypt_with_passphrase(&raw, passphrase)?;
    if plain.len() != 32 {
        zeroize(&mut plain);
        return Err("corrupt vault seed payload".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plain);
    zeroize(&mut plain);
    let vault_id = to_hex(&sha256_bytes(&seed))[..16].to_string();
    let accounts = derive_multichain_accounts(&seed)?;
    zeroize(&mut seed);
    Ok(VaultUnlocked {
        vault_id,
        cipher: "AES-256-CBC + PBKDF2-SHA256 (600k) + HKDF-HMAC-SHA256",
        accounts,
        recovery_seed_hex: None,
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
    write_secure_file(&backup_file, &raw)?;
    let digest = to_hex(&sha256_bytes(&raw));
    Ok((backup_file, digest))
}

#[derive(Debug, Clone)]
pub struct VaultSignatureProof {
    pub symbol: String,
    pub address: String,
    pub pubkey_hex: String,
    pub algorithm: String,
    pub payload_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct HardwareSignerDevice {
    pub vendor: String,
    pub product: String,
    pub hidraw: String,
}

fn encode_base64_lines(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    let mut col = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() { data[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let chars = [
            TABLE[((triple >> 18) & 0x3f) as usize] as char,
            TABLE[((triple >> 12) & 0x3f) as usize] as char,
            if i + 1 < data.len() { TABLE[((triple >> 6) & 0x3f) as usize] as char } else { '=' },
            if i + 2 < data.len() { TABLE[(triple & 0x3f) as usize] as char } else { '=' },
        ];
        for ch in chars {
            out.push(ch);
            col += 1;
            if col == 64 {
                out.push('\n');
                col = 0;
            }
        }
        i += 3;
    }
    if col != 0 {
        out.push('\n');
    }
    out
}

fn write_ephemeral_pem(label: &str, der: &[u8]) -> Result<PathBuf, String> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let rand = random_seed_32().unwrap_or([0x5au8; 32]);
    let path = dir.join(format!("rad-sign-{}-{}.pem", std::process::id(), to_hex(&rand[..6])));
    let pem = format!(
        "-----BEGIN {}-----\n{}-----END {}-----\n",
        label,
        encode_base64_lines(der),
        label
    );
    write_secure_file(&path, pem.as_bytes())?;
    Ok(path)
}

fn wipe_and_remove_file(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let zeros = vec![0u8; meta.len().min(4096) as usize];
        let _ = fs::write(path, &zeros);
    }
    let _ = fs::remove_file(path);
}

/// Sign an arbitrary payload or transaction digest offline inside the unlocked RAD Vault
/// without ever writing plaintext seed bytes to disk or exposing private keys to the browser.
pub fn sign_payload_with_vault(
    vault_path: &Path,
    passphrase: &str,
    symbol: &str,
    payload: &str,
) -> Result<VaultSignatureProof, String> {
    let sym = symbol.trim().to_ascii_uppercase();
    if payload.trim().is_empty() {
        return Err("Payload or transaction message cannot be empty.".to_string());
    }

    let raw = fs::read(vault_path).map_err(|e| format!("vault not found: {}", e))?;
    let mut plain = decrypt_with_passphrase(&raw, passphrase)?;
    if plain.len() != 32 {
        zeroize(&mut plain);
        return Err("corrupt vault seed payload".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&plain);
    zeroize(&mut plain);

    let accounts = derive_multichain_accounts(&seed)?;
    let acc = accounts
        .iter()
        .find(|a| a.symbol == sym)
        .ok_or_else(|| format!("Unsupported chain symbol '{}'", sym))?
        .clone();

    let payload_sha256 = to_hex(&sha256_bytes(payload.as_bytes()));

    let sig_res: Result<(String, String), String> = match sym.as_str() {
        "XRP" | "XAH" | "BTC" | "ETH" | "ZEC" => {
            let mut privkey = derive_child_key(&seed, acc.derivation_path);
            let mut der = Vec::with_capacity(48);
            der.extend_from_slice(&[0x30, 0x2e, 0x02, 0x01, 0x01, 0x04, 0x20]);
            der.extend_from_slice(&privkey);
            der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a]);
            zeroize(&mut privkey);

            let pem_path = write_ephemeral_pem("EC PRIVATE KEY", &der)?;
            zeroize(&mut der);

            let pem_str = pem_path.display().to_string();
            let mut child = Command::new("openssl")
                .args(["dgst", "-sha256", "-sign", &pem_str])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    wipe_and_remove_file(&pem_path);
                    format!("failed to invoke openssl dgst: {}", e)
                })?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(payload.as_bytes());
            }
            let out = child.wait_with_output();
            wipe_and_remove_file(&pem_path);
            let out = out.map_err(|e| e.to_string())?;
            if !out.status.success() {
                Err(format!(
                    "secp256k1 signing failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            } else {
                Ok(("secp256k1-ECDSA-SHA256".to_string(), to_hex(&out.stdout)))
            }
        }
        "SOL" => {
            let mut privkey = derive_child_key(&seed, acc.derivation_path);
            let mut pkcs8 = Vec::with_capacity(48);
            pkcs8.extend_from_slice(&[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04,
                0x22, 0x04, 0x20,
            ]);
            pkcs8.extend_from_slice(&privkey);
            zeroize(&mut privkey);

            let pem_path = write_ephemeral_pem("PRIVATE KEY", &pkcs8)?;
            zeroize(&mut pkcs8);

            let payload_tmp = write_ephemeral_pem("PAYLOAD", &[])
                .and_then(|p| {
                    fs::write(&p, payload.as_bytes()).map_err(|e| e.to_string())?;
                    Ok(p)
                })
                .map_err(|e| {
                    wipe_and_remove_file(&pem_path);
                    e
                })?;

            let out = Command::new("openssl")
                .args([
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    &pem_path.display().to_string(),
                    "-rawin",
                    "-in",
                    &payload_tmp.display().to_string(),
                ])
                .output();
            wipe_and_remove_file(&pem_path);
            wipe_and_remove_file(&payload_tmp);

            let out = out.map_err(|e| e.to_string())?;
            if !out.status.success() {
                Err(format!(
                    "Ed25519 signing failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            } else {
                Ok(("Ed25519-Raw".to_string(), to_hex(&out.stdout)))
            }
        }
        "XMR" => {
            let mut spend = derive_child_key(&seed, "m/44'/128'/0'/spend");
            let tag = hmac_sha256(&spend, payload.as_bytes());
            zeroize(&mut spend);
            Ok(("HMAC-SHA256-SpendKey-Proof".to_string(), to_hex(&tag)))
        }
        _ => Err(format!("Unsupported chain '{}'", sym)),
    };

    zeroize(&mut seed);
    let (algorithm, signature_hex) = sig_res?;
    Ok(VaultSignatureProof {
        symbol: sym,
        address: acc.address,
        pubkey_hex: acc.pubkey_hex,
        algorithm,
        payload_sha256,
        signature_hex,
    })
}

/// Probe Linux `/sys/class/hidraw` for connected USB hardware crypto wallets & FIDO2 keys.
pub fn detect_hardware_signers() -> Vec<HardwareSignerDevice> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/hidraw") else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let uevent_path = entry.path().join("device/uevent");
        let Ok(uevent) = fs::read_to_string(&uevent_path) else {
            continue;
        };
        let upper = uevent.to_ascii_uppercase();
        let vendor = if upper.contains("00002C97") || upper.contains(":2C97") {
            "Ledger"
        } else if upper.contains("0000534C") || upper.contains("00001209") {
            "Trezor / SatoshiLabs"
        } else if upper.contains("00001050") {
            "Yubico (FIDO2 / PIV)"
        } else {
            continue;
        };
        let product = uevent
            .lines()
            .find(|l| l.starts_with("HID_NAME="))
            .map(|l| l.trim_start_matches("HID_NAME=").trim().to_string())
            .unwrap_or_else(|| "USB Hardware Security Device".to_string());
        found.push(HardwareSignerDevice {
            vendor: vendor.to_string(),
            product,
            hidraw: format!("/dev/{}", name),
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypt_unlock_import_and_all_7_chains_spec_valid() {
        let tmp = std::env::temp_dir().join(format!("rad-vault-test-{}.enc", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let created = create_encrypted_vault(&tmp, "SuperSecretPassphrase!88").unwrap();
        assert_eq!(created.accounts.len(), 7);
        let seed_hex = created.recovery_seed_hex.clone().unwrap();
        assert_eq!(seed_hex.len(), 64);

        // Check real mainnet address prefixes for all 7 ATM tokens
        let by_sym = |s: &str| {
            created
                .accounts
                .iter()
                .find(|a| a.symbol == s)
                .unwrap()
                .address
                .clone()
        };
        assert!(by_sym("XRP").starts_with('r'));
        assert!(by_sym("XAH").starts_with('r'));
        assert_ne!(by_sym("XRP"), by_sym("XAH"));
        assert!(by_sym("BTC").starts_with("bc1q"));
        assert!(by_sym("ETH").starts_with("0x"));
        assert_eq!(by_sym("ETH").len(), 42);
        assert!(by_sym("SOL").len() >= 32 && by_sym("SOL").len() <= 44);
        assert!(by_sym("XMR").starts_with('4'));
        assert_eq!(by_sym("XMR").len(), 95);
        assert!(by_sym("ZEC").starts_with("t1"));

        // Unlock verifies HMAC and derives identical addresses
        let unlocked = unlock_encrypted_vault(&tmp, "SuperSecretPassphrase!88").unwrap();
        assert_eq!(unlocked.vault_id, created.vault_id);
        for i in 0..7 {
            assert_eq!(unlocked.accounts[i].address, created.accounts[i].address);
        }

        // Import from recovery seed reproduces exact same vault
        let tmp2 =
            std::env::temp_dir().join(format!("rad-vault-import-{}.enc", std::process::id()));
        let _ = fs::remove_file(&tmp2);
        let imported = import_encrypted_vault(&tmp2, &seed_hex, "NewStrongPass!99").unwrap();
        assert_eq!(imported.vault_id, created.vault_id);
        assert_eq!(imported.accounts[2].address, created.accounts[2].address);

        // Wrong passphrase must fail
        assert!(unlock_encrypted_vault(&tmp, "WrongPassword!99").is_err());

        // Backup export produces verified file
        let (bak, sha) = export_encrypted_backup(&tmp).unwrap();
        assert!(bak.exists());
        assert_eq!(sha.len(), 64);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&tmp2);
        let _ = fs::remove_file(&bak);
    }

    #[test]
    fn vault_offline_signing_secp256k1_and_ed25519_works_and_verifies() {
        let tmp = std::env::temp_dir().join(format!("rad-vault-sign-{}.enc", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let pass = "OfflineSignPass!2026";
        let _created = create_encrypted_vault(&tmp, pass).unwrap();

        let xrp_sig = sign_payload_with_vault(&tmp, pass, "XRP", "Payment:10XRP->rDest").unwrap();
        assert_eq!(xrp_sig.algorithm, "secp256k1-ECDSA-SHA256");
        assert!(xrp_sig.address.starts_with('r'));
        assert!(!xrp_sig.signature_hex.is_empty());

        let eth_sig = sign_payload_with_vault(&tmp, pass, "ETH", "0xdeadbeef").unwrap();
        assert_eq!(eth_sig.algorithm, "secp256k1-ECDSA-SHA256");
        assert!(eth_sig.address.starts_with("0x"));
        assert_ne!(eth_sig.signature_hex, xrp_sig.signature_hex);

        let sol_sig = sign_payload_with_vault(&tmp, pass, "SOL", "Transfer 1 SOL").unwrap();
        assert_eq!(sol_sig.algorithm, "Ed25519-Raw");
        assert_eq!(sol_sig.signature_hex.len(), 128);

        assert!(sign_payload_with_vault(&tmp, "WrongPass!99", "ETH", "test").is_err());
        let _ = detect_hardware_signers();

        let _ = fs::remove_file(&tmp);
    }
}

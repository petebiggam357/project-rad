use crate::sha256::{from_hex, sha256_file, to_hex};
use crate::wots::{
    derive_merkle_root, deserialize_sig, domain_message_digest, random_seed_32, serialize_sig,
    sign_digest, verify_digest,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct HybridSignature {
    pub file_sha256_hex: String,
    pub pq_alg: String,
    pub pq_sig_hex: String,
    pub classical_alg: String,
    pub classical_sig_hex: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub sha256_ok: bool,
    pub pq_ok: bool,
    pub classical_ok: Option<bool>,
    pub file_sha256_hex: String,
    pub pq_alg: String,
    pub classical_alg: String,
}

impl VerifyReport {
    pub fn is_valid(&self) -> bool {
        self.sha256_ok && self.pq_ok && self.classical_ok.unwrap_or(true)
    }
}

/// Generate a Hybrid Post-Quantum (WOTS+ Merkle SHA-256) + Classical (Ed25519 via OpenSSL) keypair.
pub fn generate_hybrid_keypair(out_dir: &Path) -> Result<(String, bool), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("failed to create key dir: {}", e))?;

    let seed = random_seed_32().map_err(|e| format!("failed to read /dev/urandom: {}", e))?;
    let root = derive_merkle_root(&seed);
    let root_hex = to_hex(&root);

    fs::write(out_dir.join("rad.pq.key"), to_hex(&seed))
        .map_err(|e| format!("failed to write rad.pq.key: {}", e))?;
    fs::write(out_dir.join("rad.pq.pub"), &root_hex)
        .map_err(|e| format!("failed to write rad.pq.pub: {}", e))?;
    fs::write(out_dir.join("rad.pq.index"), "0")
        .map_err(|e| format!("failed to write rad.pq.index: {}", e))?;

    // Optional classical Ed25519 co-signing key via host OpenSSL
    let ed_priv = out_dir.join("rad.ed25519.pem");
    let ed_pub = out_dir.join("rad.ed25519.pub");
    let ed_ok = Command::new("openssl")
        .args(["genpkey", "-algorithm", "ED25519", "-out"])
        .arg(&ed_priv)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
        && Command::new("openssl")
            .args(["pkey", "-in"])
            .arg(&ed_priv)
            .args(["-pubout", "-out"])
            .arg(&ed_pub)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    Ok((root_hex, ed_ok))
}

/// Sign `target_file` with both the WOTS+ Merkle PQ key and (if present) the Ed25519 classical key,
/// writing `<target_file>.radsig`.
pub fn sign_file_hybrid(key_dir: &Path, target_file: &Path) -> Result<PathBuf, String> {
    let seed_hex = fs::read_to_string(key_dir.join("rad.pq.key"))
        .map_err(|e| format!("failed to read rad.pq.key: {}", e))?;
    let seed_bytes = from_hex(&seed_hex)?;
    if seed_bytes.len() != 32 {
        return Err("rad.pq.key must be 32 bytes (64 hex chars)".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);

    let index_path = key_dir.join("rad.pq.index");
    let leaf_index: u32 = fs::read_to_string(&index_path)
        .unwrap_or_else(|_| "0".to_string())
        .trim()
        .parse()
        .map_err(|_| "corrupt rad.pq.index".to_string())?;

    let file_hash = sha256_file(target_file)
        .map_err(|e| format!("failed to hash '{}': {}", target_file.display(), e))?;
    let msg_digest = domain_message_digest(&file_hash);

    let pq_sig = sign_digest(&seed, leaf_index, &msg_digest)?;
    let pq_sig_hex = to_hex(&serialize_sig(&pq_sig));

    // Advance one-time leaf index immediately so a WOTS+ leaf is never reused
    fs::write(&index_path, format!("{}", leaf_index + 1))
        .map_err(|e| format!("failed to advance rad.pq.index: {}", e))?;

    // Classical Ed25519 co-signature over the domain digest
    let ed_priv = key_dir.join("rad.ed25519.pem");
    let classical_sig_hex = if ed_priv.exists() {
        let tmp_msg = std::env::temp_dir().join(format!("rad-msg-{}.bin", std::process::id()));
        let tmp_sig = std::env::temp_dir().join(format!("rad-sig-{}.bin", std::process::id()));
        fs::write(&tmp_msg, &msg_digest).map_err(|e| e.to_string())?;
        let status = Command::new("openssl")
            .args(["pkeyutl", "-sign", "-inkey"])
            .arg(&ed_priv)
            .args(["-rawin", "-in"])
            .arg(&tmp_msg)
            .arg("-out")
            .arg(&tmp_sig)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let res = if status {
            fs::read(&tmp_sig).ok().map(|b| to_hex(&b))
        } else {
            None
        };
        let _ = fs::remove_file(&tmp_msg);
        let _ = fs::remove_file(&tmp_sig);
        res
    } else {
        None
    };

    let sig_path = PathBuf::from(format!("{}.radsig", target_file.display()));
    let mut content = String::new();
    content.push_str("version=1\n");
    content.push_str(&format!("sha256={}\n", to_hex(&file_hash)));
    content.push_str("pq_alg=WOTS+-SHA256-MERKLE16\n");
    content.push_str(&format!("pq_sig={}\n", pq_sig_hex));
    if let Some(ref c_hex) = classical_sig_hex {
        content.push_str("classical_alg=Ed25519\n");
        content.push_str(&format!("classical_sig={}\n", c_hex));
    } else {
        content.push_str("classical_alg=none\n");
    }

    fs::write(&sig_path, content)
        .map_err(|e| format!("failed to write '{}': {}", sig_path.display(), e))?;
    Ok(sig_path)
}

/// Verify `<target_file>` against `<target_file>.radsig` using `pub_dir/rad.pq.pub`
/// and (when present) `pub_dir/rad.ed25519.pub`.
pub fn verify_file_hybrid(pub_dir: &Path, target_file: &Path) -> Result<VerifyReport, String> {
    let sig_path = PathBuf::from(format!("{}.radsig", target_file.display()));
    let raw = fs::read_to_string(&sig_path)
        .map_err(|e| format!("missing or unreadable signature '{}': {}", sig_path.display(), e))?;

    let mut expected_sha = String::new();
    let mut pq_alg = String::new();
    let mut pq_sig_hex = String::new();
    let mut classical_alg = "none".to_string();
    let mut classical_sig_hex: Option<String> = None;

    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "sha256" => expected_sha = v.trim().to_string(),
                "pq_alg" => pq_alg = v.trim().to_string(),
                "pq_sig" => pq_sig_hex = v.trim().to_string(),
                "classical_alg" => classical_alg = v.trim().to_string(),
                "classical_sig" => classical_sig_hex = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }

    let actual_hash = sha256_file(target_file)
        .map_err(|e| format!("failed to hash '{}': {}", target_file.display(), e))?;
    let actual_hex = to_hex(&actual_hash);
    let sha256_ok = actual_hex == expected_sha;

    let root_hex = fs::read_to_string(pub_dir.join("rad.pq.pub"))
        .map_err(|e| format!("failed to read rad.pq.pub: {}", e))?;
    let root_bytes = from_hex(&root_hex)?;
    if root_bytes.len() != 32 {
        return Err("rad.pq.pub must be 32 bytes (64 hex chars)".to_string());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes);

    let msg_digest = domain_message_digest(&actual_hash);
    let pq_sig_bytes = from_hex(&pq_sig_hex)?;
    let pq_sig = deserialize_sig(&pq_sig_bytes)?;
    let pq_ok = verify_digest(&root, &msg_digest, &pq_sig);

    let ed_pub = pub_dir.join("rad.ed25519.pub");
    let classical_ok = if let (Some(c_hex), true) = (classical_sig_hex, ed_pub.exists()) {
        let sig_bytes = from_hex(&c_hex)?;
        let tmp_msg = std::env::temp_dir().join(format!("rad-vmsg-{}.bin", std::process::id()));
        let tmp_sig = std::env::temp_dir().join(format!("rad-vsig-{}.bin", std::process::id()));
        fs::write(&tmp_msg, &msg_digest).map_err(|e| e.to_string())?;
        fs::write(&tmp_sig, &sig_bytes).map_err(|e| e.to_string())?;
        let ok = Command::new("openssl")
            .args(["pkeyutl", "-verify", "-pubin", "-inkey"])
            .arg(&ed_pub)
            .args(["-rawin", "-in"])
            .arg(&tmp_msg)
            .arg("-sigfile")
            .arg(&tmp_sig)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let _ = fs::remove_file(&tmp_msg);
        let _ = fs::remove_file(&tmp_sig);
        Some(ok)
    } else {
        None
    };

    Ok(VerifyReport {
        sha256_ok,
        pq_ok,
        classical_ok,
        file_sha256_hex: actual_hex,
        pq_alg,
        classical_alg,
    })
}

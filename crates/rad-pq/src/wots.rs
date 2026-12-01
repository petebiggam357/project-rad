use crate::sha256::{sha256_bytes, Sha256};
use std::fs::File;
use std::io::{self, Read};

/// Winternitz parameter w = 16 (4-bit nibbles):
/// - Message digest = 32 bytes = 64 nibbles (len1 = 64)
/// - Max checksum = 64 * 15 = 960 -> fits in 3 nibbles (len2 = 3, max 4095)
/// - Total hash chains per WOTS+ signature = 67
pub const WOTS_LEN: usize = 67;
const WOTS_W: usize = 16;

/// Merkle tree height 4 => 16 one-time WOTS+ signing leaves per master seed.
pub const MERKLE_HEIGHT: usize = 4;
pub const MERKLE_LEAVES: usize = 1 << MERKLE_HEIGHT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSignature {
    pub leaf_index: u32,
    pub wots_sig: Vec<[u8; 32]>,
    pub auth_path: Vec<[u8; 32]>,
}

/// Read cryptographically secure random bytes from `/dev/urandom`.
pub fn random_seed_32() -> io::Result<[u8; 32]> {
    let mut f = File::open("/dev/urandom")?;
    let mut seed = [0u8; 32];
    f.read_exact(&mut seed)?;
    Ok(seed)
}

fn chain_hash(input: &[u8; 32], steps: usize, domain_leaf: u32, domain_chain: usize) -> [u8; 32] {
    let mut cur = *input;
    for step in 0..steps {
        let mut h = Sha256::new();
        h.update(b"RAD-WOTS-CHAIN-v1");
        h.update(&domain_leaf.to_be_bytes());
        h.update(&(domain_chain as u32).to_be_bytes());
        h.update(&(step as u32).to_be_bytes());
        h.update(&cur);
        cur = h.finalize();
    }
    cur
}

/// Continue hashing from an intermediate chain position `start_step` for `remaining_steps`.
fn chain_hash_from(
    input: &[u8; 32],
    start_step: usize,
    remaining_steps: usize,
    domain_leaf: u32,
    domain_chain: usize,
) -> [u8; 32] {
    let mut cur = *input;
    for offset in 0..remaining_steps {
        let step = start_step + offset;
        let mut h = Sha256::new();
        h.update(b"RAD-WOTS-CHAIN-v1");
        h.update(&domain_leaf.to_be_bytes());
        h.update(&(domain_chain as u32).to_be_bytes());
        h.update(&(step as u32).to_be_bytes());
        h.update(&cur);
        cur = h.finalize();
    }
    cur
}

fn derive_sk_element(master_seed: &[u8; 32], leaf: u32, chain: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RAD-WOTS-SK-v1");
    h.update(master_seed);
    h.update(&leaf.to_be_bytes());
    h.update(&(chain as u32).to_be_bytes());
    h.finalize()
}

fn digest_to_nibbles_with_checksum(digest: &[u8; 32]) -> [usize; WOTS_LEN] {
    let mut out = [0usize; WOTS_LEN];
    let mut checksum: usize = 0;

    for (i, &byte) in digest.iter().enumerate() {
        let hi = (byte >> 4) as usize;
        let lo = (byte & 0x0F) as usize;
        out[i * 2] = hi;
        out[i * 2 + 1] = lo;
        checksum += (WOTS_W - 1) - hi;
        checksum += (WOTS_W - 1) - lo;
    }

    // 3 base-16 checksum nibbles (big-endian)
    out[64] = (checksum >> 8) & 0x0F;
    out[65] = (checksum >> 4) & 0x0F;
    out[66] = checksum & 0x0F;
    out
}

fn wots_leaf_pk_hash(master_seed: &[u8; 32], leaf: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RAD-WOTS-PK-v1");
    h.update(&leaf.to_be_bytes());
    for chain in 0..WOTS_LEN {
        let sk = derive_sk_element(master_seed, leaf, chain);
        let pk_elem = chain_hash(&sk, WOTS_W - 1, leaf, chain);
        h.update(&pk_elem);
    }
    h.finalize()
}

fn merkle_parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RAD-MERKLE-NODE-v1");
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Compute the 32-byte Merkle root public key from a 32-byte master seed.
pub fn derive_merkle_root(master_seed: &[u8; 32]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = (0..MERKLE_LEAVES as u32)
        .map(|leaf| wots_leaf_pk_hash(master_seed, leaf))
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(merkle_parent(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Sign a 32-byte digest using a specific WOTS+ leaf index (0..MERKLE_LEAVES).
pub fn sign_digest(
    master_seed: &[u8; 32],
    leaf_index: u32,
    digest: &[u8; 32],
) -> Result<PqSignature, String> {
    if (leaf_index as usize) >= MERKLE_LEAVES {
        return Err(format!(
            "WOTS+ Merkle tree exhausted (leaf {} >= max {}); rotate PQ keypair",
            leaf_index, MERKLE_LEAVES
        ));
    }

    let nibbles = digest_to_nibbles_with_checksum(digest);
    let mut wots_sig = Vec::with_capacity(WOTS_LEN);
    for (chain, &steps) in nibbles.iter().enumerate() {
        let sk = derive_sk_element(master_seed, leaf_index, chain);
        wots_sig.push(chain_hash(&sk, steps, leaf_index, chain));
    }

    // Build authentication path from leaf to root
    let mut level: Vec<[u8; 32]> = (0..MERKLE_LEAVES as u32)
        .map(|leaf| wots_leaf_pk_hash(master_seed, leaf))
        .collect();
    let mut idx = leaf_index as usize;
    let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);

    while level.len() > 1 {
        let sibling = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        auth_path.push(level[sibling]);

        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(merkle_parent(&pair[0], &pair[1]));
        }
        level = next;
        idx /= 2;
    }

    Ok(PqSignature {
        leaf_index,
        wots_sig,
        auth_path,
    })
}

/// Verify a WOTS+ Merkle Post-Quantum signature against a 32-byte Merkle root public key.
pub fn verify_digest(root_pk: &[u8; 32], digest: &[u8; 32], sig: &PqSignature) -> bool {
    if sig.wots_sig.len() != WOTS_LEN
        || sig.auth_path.len() != MERKLE_HEIGHT
        || (sig.leaf_index as usize) >= MERKLE_LEAVES
    {
        return false;
    }

    let nibbles = digest_to_nibbles_with_checksum(digest);
    let mut h = Sha256::new();
    h.update(b"RAD-WOTS-PK-v1");
    h.update(&sig.leaf_index.to_be_bytes());
    for (chain, &steps) in nibbles.iter().enumerate() {
        let remaining = (WOTS_W - 1) - steps;
        let pk_elem = chain_hash_from(&sig.wots_sig[chain], steps, remaining, sig.leaf_index, chain);
        h.update(&pk_elem);
    }
    let mut cur = h.finalize();

    let mut idx = sig.leaf_index as usize;
    for sibling in &sig.auth_path {
        cur = if idx % 2 == 0 {
            merkle_parent(&cur, sibling)
        } else {
            merkle_parent(sibling, &cur)
        };
        idx /= 2;
    }

    // Constant-time-style equality check
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= cur[i] ^ root_pk[i];
    }
    diff == 0
}

pub fn serialize_sig(sig: &PqSignature) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + (WOTS_LEN + MERKLE_HEIGHT) * 32);
    out.extend_from_slice(&sig.leaf_index.to_be_bytes());
    for elem in &sig.wots_sig {
        out.extend_from_slice(elem);
    }
    for node in &sig.auth_path {
        out.extend_from_slice(node);
    }
    out
}

pub fn deserialize_sig(bytes: &[u8]) -> Result<PqSignature, String> {
    let expected = 4 + (WOTS_LEN + MERKLE_HEIGHT) * 32;
    if bytes.len() != expected {
        return Err(format!(
            "invalid PQ signature length: got {}, expected {}",
            bytes.len(),
            expected
        ));
    }
    let leaf_index = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut offset = 4;
    let mut wots_sig = Vec::with_capacity(WOTS_LEN);
    for _ in 0..WOTS_LEN {
        let mut elem = [0u8; 32];
        elem.copy_from_slice(&bytes[offset..offset + 32]);
        wots_sig.push(elem);
        offset += 32;
    }
    let mut auth_path = Vec::with_capacity(MERKLE_HEIGHT);
    for _ in 0..MERKLE_HEIGHT {
        let mut node = [0u8; 32];
        node.copy_from_slice(&bytes[offset..offset + 32]);
        auth_path.push(node);
        offset += 32;
    }
    Ok(PqSignature {
        leaf_index,
        wots_sig,
        auth_path,
    })
}

/// Convenience helper for hashing a message before signing.
pub fn domain_message_digest(file_sha256: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(20 + 32);
    buf.extend_from_slice(b"RAD-EXT-MANIFEST-v1:");
    buf.extend_from_slice(file_sha256);
    sha256_bytes(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wots_merkle_sign_verify_and_tamper_detection() {
        let seed = [0x42u8; 32];
        let root = derive_merkle_root(&seed);
        let digest = sha256_bytes(b"project-rad-test-extension-v0.0.1-alpha");

        let sig = sign_digest(&seed, 3, &digest).expect("sign should succeed");
        assert!(verify_digest(&root, &digest, &sig));

        // Round-trip serialization
        let raw = serialize_sig(&sig);
        let parsed = deserialize_sig(&raw).expect("deserialize should succeed");
        assert!(verify_digest(&root, &digest, &parsed));

        // 1-bit tamper in message must fail
        let mut tampered_digest = digest;
        tampered_digest[0] ^= 0x01;
        assert!(!verify_digest(&root, &tampered_digest, &sig));

        // 1-bit tamper in signature must fail
        let mut tampered_sig = sig.clone();
        tampered_sig.wots_sig[5][0] ^= 0x80;
        assert!(!verify_digest(&root, &digest, &tampered_sig));
    }
}

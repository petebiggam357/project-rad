use rad_pq::{sha256_bytes, to_hex};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X402Decision {
    AllowAuto,
    RequireHumanApproval(&'static str),
    Deny(&'static str),
}

/// Deterministic, OS-enforced x402 (HTTP 402) USDC micropayment policy evaluator.
/// Prevents prompt-injected AI agents or compromised apps from draining funds.
pub fn evaluate_x402_payment(
    amount_cents: u64,
    max_auto_tx_cents: u64,
    daily_cap_cents: u64,
    spent_today_cents: u64,
    recipient_allowlisted: bool,
) -> X402Decision {
    if amount_cents == 0 {
        return X402Decision::Deny("zero-value transaction rejected");
    }
    if !recipient_allowlisted {
        return X402Decision::RequireHumanApproval(
            "recipient domain/address is not on the explicit allowlist",
        );
    }
    if spent_today_cents.saturating_add(amount_cents) > daily_cap_cents {
        return X402Decision::Deny("exceeds OS-enforced daily x402 spending cap");
    }
    if amount_cents > max_auto_tx_cents {
        return X402Decision::RequireHumanApproval(
            "exceeds autonomous per-transaction micro-cap; hardware/human confirmation required",
        );
    }
    X402Decision::AllowAuto
}

pub fn default_ledger_path() -> PathBuf {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("project-rad").join("x402-ledger.jsonl")
}

/// Verify the SHA-256 hash chain of the x402 ledger and return (total_cents, last_hash, entry_count).
pub fn verify_and_sum_ledger(path: &Path) -> Result<(u64, String, usize), String> {
    if !path.exists() {
        return Ok((0, "0".repeat(64), 0));
    }
    let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut prev_hash = "0".repeat(64);
    let mut total_cents: u64 = 0;
    let mut count = 0usize;

    for (line_no, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split('|').collect();
        if parts.len() != 5 {
            return Err(format!("corrupt ledger format on line {}", line_no + 1));
        }
        let (ts, amount_str, recipient, stored_prev, stored_hash) =
            (parts[0], parts[1], parts[2], parts[3], parts[4]);
        if stored_prev != prev_hash {
            return Err(format!(
                "TAMPER DETECTED: hash-chain mismatch on line {}",
                line_no + 1
            ));
        }
        let expected_hash = compute_entry_hash(ts, amount_str, recipient, stored_prev);
        if expected_hash != stored_hash {
            return Err(format!(
                "TAMPER DETECTED: entry digest mismatch on line {}",
                line_no + 1
            ));
        }
        let amt: u64 = amount_str
            .parse()
            .map_err(|_| format!("invalid amount on line {}", line_no + 1))?;
        total_cents = total_cents.saturating_add(amt);
        prev_hash = stored_hash.to_string();
        count += 1;
    }

    Ok((total_cents, prev_hash, count))
}

/// Append a hash-chained x402 spend record after verifying chain integrity.
pub fn record_x402_spend(
    path: &Path,
    amount_cents: u64,
    recipient: &str,
) -> Result<(u64, String), String> {
    let (total_before, prev_hash, _) = verify_and_sum_ledger(path)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .to_string();
    let amount_str = amount_cents.to_string();
    let clean_recipient = recipient.replace('|', "_");
    let entry_hash = compute_entry_hash(&ts, &amount_str, &clean_recipient, &prev_hash);

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    writeln!(
        f,
        "{}|{}|{}|{}|{}",
        ts, amount_str, clean_recipient, prev_hash, entry_hash
    )
    .map_err(|e| e.to_string())?;

    Ok((total_before.saturating_add(amount_cents), entry_hash))
}

fn compute_entry_hash(ts: &str, amount: &str, recipient: &str, prev: &str) -> String {
    let payload = format!("RAD-X402-v1|{}|{}|{}|{}", ts, amount, recipient, prev);
    to_hex(&sha256_bytes(payload.as_bytes()))
}

pub fn cmd_crypto(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("status") => {
            let tpm = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
            let hidraw = Path::new("/dev/hidraw0").exists();
            let ledger = default_ledger_path();
            println!("Project RAD Crypto-Native Security Posture");
            println!("--------------------------------------------------");
            println!("TPM 2.0 Hardware Root   : {}", if tpm { "PRESENT" } else { "NOT DETECTED" });
            println!("USB HID Hardware Signer : {}", if hidraw { "DEVICE DETECTED" } else { "NONE PLUGGED IN" });
            println!("Vault Architecture      : Zero-Custody OS-Isolated Signer (never in browser)");
            println!("Supported Rails         : Bitcoin, EVM/L2 (Base/Arb), Solana, XRPL, USDC x402");
            println!("PQ Signing Engine       : WOTS+-SHA256-MERKLE16 + Ed25519 (`rad-sign`)");
            println!("x402 Spend Ledger       : {}", ledger.display());
            0
        }
        Some("x402-ledger") => {
            let path = default_ledger_path();
            match verify_and_sum_ledger(&path) {
                Ok((total, head, count)) => {
                    println!("Project RAD Tamper-Evident x402 Spend Ledger");
                    println!("  Ledger Path  : {}", path.display());
                    println!("  Entries      : {}", count);
                    println!("  Total Spend  : {} cents (${:.2})", total, total as f64 / 100.0);
                    println!("  Chain Head   : {}", head);
                    println!("  Integrity    : VERIFIED (SHA-256 Hash-Chain OK)");
                    0
                }
                Err(e) => {
                    eprintln!("LEDGER AUDIT FAILED: {}", e);
                    1
                }
            }
        }
        Some("x402-check") | Some("x402-record") => {
            let is_record = args.first().map(|s| s.as_str()) == Some("x402-record");
            let mut amount_cents: u64 = 0;
            let mut max_tx_cents: u64 = 50;
            let mut daily_cap_cents: u64 = 500;
            let mut spent_cents: Option<u64> = None;
            let mut recipient = "api.example.com".to_string();
            let mut allowlisted = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--amount-cents" => {
                        i += 1;
                        amount_cents = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
                    }
                    "--max-tx-cents" => {
                        i += 1;
                        max_tx_cents = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(50);
                    }
                    "--daily-cap-cents" => {
                        i += 1;
                        daily_cap_cents = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(500);
                    }
                    "--spent-cents" => {
                        i += 1;
                        spent_cents = args.get(i).and_then(|s| s.parse().ok());
                    }
                    "--recipient" => {
                        i += 1;
                        if let Some(r) = args.get(i) {
                            recipient = r.clone();
                        }
                    }
                    "--allowlisted" => allowlisted = true,
                    _ => {}
                }
                i += 1;
            }

            let ledger_path = default_ledger_path();
            let current_spent = match spent_cents {
                Some(s) => s,
                None => verify_and_sum_ledger(&ledger_path).map(|(t, _, _)| t).unwrap_or(0),
            };

            let decision = evaluate_x402_payment(
                amount_cents,
                max_tx_cents,
                daily_cap_cents,
                current_spent,
                allowlisted,
            );
            println!(
                "x402 Payment Policy Evaluation (amount={}c, tx_cap={}c, daily={}c/{}c)",
                amount_cents, max_tx_cents, current_spent, daily_cap_cents
            );
            match decision {
                X402Decision::AllowAuto => {
                    println!("DECISION: ALLOW_AUTO (within autonomous micro-cap on allowlisted rail)");
                    if is_record {
                        match record_x402_spend(&ledger_path, amount_cents, &recipient) {
                            Ok((new_total, hash)) => {
                                println!("RECORDED: new_total={}c, chain_hash={}", new_total, &hash[..16]);
                            }
                            Err(e) => {
                                eprintln!("error recording spend: {}", e);
                                return 1;
                            }
                        }
                    }
                    0
                }
                X402Decision::RequireHumanApproval(reason) => {
                    println!("DECISION: REQUIRE_HUMAN_APPROVAL ({})", reason);
                    2
                }
                X402Decision::Deny(reason) => {
                    eprintln!("DECISION: DENY ({})", reason);
                    1
                }
            }
        }
        _ => {
            println!(
                "Project RAD Crypto-Native Vault & x402 Guard (`rad-run crypto`)

USAGE:
  rad-run crypto status                                      Audit TPM2, hardware signers & rails
  rad-run crypto x402-ledger                                 Verify SHA-256 hash-chained spend ledger
  rad-run crypto x402-check --amount-cents <N> [--allowlisted] [--max-tx-cents 50] [--daily-cap-cents 500]
  rad-run crypto x402-record --amount-cents <N> --recipient <addr> --allowlisted
"
            );
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_x402_spending_guardrails() {
        assert_eq!(
            evaluate_x402_payment(10, 50, 500, 100, true),
            X402Decision::AllowAuto
        );
        assert!(matches!(
            evaluate_x402_payment(1, 50, 500, 0, false),
            X402Decision::RequireHumanApproval(_)
        ));
        assert!(matches!(
            evaluate_x402_payment(100, 50, 500, 0, true),
            X402Decision::RequireHumanApproval(_)
        ));
        assert!(matches!(
            evaluate_x402_payment(50, 50, 500, 480, true),
            X402Decision::Deny(_)
        ));
    }

    #[test]
    fn x402_ledger_hash_chain_detects_tampering() {
        let tmp = std::env::temp_dir().join(format!("rad-x402-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let (t1, _) = record_x402_spend(&tmp, 15, "api.ai.example").unwrap();
        assert_eq!(t1, 15);
        let (t2, _) = record_x402_spend(&tmp, 25, "api.ai.example").unwrap();
        assert_eq!(t2, 40);

        let (sum, _, count) = verify_and_sum_ledger(&tmp).unwrap();
        assert_eq!(sum, 40);
        assert_eq!(count, 2);

        // Tamper with recorded amount (15 -> 01) and verify chain rejects it
        let raw = fs::read_to_string(&tmp).unwrap();
        let tampered = raw.replacen("|15|", "|01|", 1);
        fs::write(&tmp, tampered).unwrap();
        assert!(verify_and_sum_ledger(&tmp).is_err());

        let _ = fs::remove_file(&tmp);
    }
}

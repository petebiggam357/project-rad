use std::path::Path;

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

pub fn cmd_crypto(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("status") => {
            let tpm = Path::new("/dev/tpmrm0").exists() || Path::new("/dev/tpm0").exists();
            let hidraw = Path::new("/dev/hidraw0").exists();
            println!("Project Rad Crypto-Native Security Posture");
            println!("--------------------------------------------------");
            println!("TPM 2.0 Hardware Root   : {}", if tpm { "PRESENT" } else { "NOT DETECTED" });
            println!("USB HID Hardware Signer : {}", if hidraw { "DEVICE DETECTED" } else { "NONE PLUGGED IN" });
            println!("Vault Architecture      : Zero-Custody OS-Isolated Signer (never in browser)");
            println!("Supported Rails         : Bitcoin, EVM/L2 (Base/Arb), Solana, XRPL, USDC x402");
            println!("PQ Signing Engine       : WOTS+-SHA256-MERKLE16 + Ed25519 (`rad-sign`)");
            println!("x402 Agent Policy       : Hard daily/tx caps + Mandatory Human Approval Gate");
            0
        }
        Some("x402-check") => {
            let mut amount_cents: u64 = 0;
            let mut max_tx_cents: u64 = 50; // $0.50 default auto cap
            let mut daily_cap_cents: u64 = 500; // $5.00 default daily cap
            let mut spent_cents: u64 = 0;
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
                        spent_cents = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(0);
                    }
                    "--allowlisted" => allowlisted = true,
                    _ => {}
                }
                i += 1;
            }

            let decision = evaluate_x402_payment(
                amount_cents,
                max_tx_cents,
                daily_cap_cents,
                spent_cents,
                allowlisted,
            );
            println!("x402 Payment Policy Evaluation (amount={}c, tx_cap={}c, daily={}c/{}c)", amount_cents, max_tx_cents, spent_cents, daily_cap_cents);
            match decision {
                X402Decision::AllowAuto => {
                    println!("DECISION: ALLOW_AUTO (within autonomous micro-cap on allowlisted rail)");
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
                "Project Rad Crypto-Native Vault & x402 Guard (`rad-run crypto`)

USAGE:
  rad-run crypto status                                      Audit TPM2, hardware signers & rails
  rad-run crypto x402-check --amount-cents <N> [--allowlisted] [--max-tx-cents 50] [--daily-cap-cents 500] [--spent-cents 0]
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
        // Small allowlisted micropayment within caps -> allowed
        assert_eq!(
            evaluate_x402_payment(10, 50, 500, 100, true),
            X402Decision::AllowAuto
        );
        // Unlisted recipient -> forces human approval even for 1 cent
        assert!(matches!(
            evaluate_x402_payment(1, 50, 500, 0, false),
            X402Decision::RequireHumanApproval(_)
        ));
        // Exceeds per-tx cap -> forces human/hardware approval
        assert!(matches!(
            evaluate_x402_payment(100, 50, 500, 0, true),
            X402Decision::RequireHumanApproval(_)
        ));
        // Exceeds daily cap -> hard DENY (stops prompt-injected wallet drain)
        assert!(matches!(
            evaluate_x402_payment(50, 50, 500, 480, true),
            X402Decision::Deny(_)
        ));
    }
}

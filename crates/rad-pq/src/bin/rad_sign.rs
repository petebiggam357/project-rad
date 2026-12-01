use rad_pq::{generate_hybrid_keypair, sign_file_hybrid, verify_file_hybrid};
use std::env;
use std::path::Path;
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!(
        "Project Rad — Hybrid Post-Quantum Signing Tool (v{VERSION})

USAGE:
  rad-sign keygen <key-dir>              Generate WOTS+ Merkle PQ + Ed25519 hybrid keypair
  rad-sign sign <key-dir> <file>         Sign file -> writes <file>.radsig
  rad-sign verify <pub-dir> <file>       Verify <file> against <file>.radsig
"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("keygen") => match args.get(1) {
            Some(dir) => match generate_hybrid_keypair(Path::new(dir)) {
                Ok((root, ed_ok)) => {
                    println!("Generated Hybrid Post-Quantum Keypair in '{}'", dir);
                    println!("  PQ Public Root (WOTS+-SHA256-MERKLE16): {}", root);
                    println!(
                        "  Classical Co-Key (Ed25519 OpenSSL)    : {}",
                        if ed_ok { "READY" } else { "SKIPPED (openssl unavailable)" }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("error: {}", e);
                    1
                }
            },
            None => {
                print_usage();
                2
            }
        },
        Some("sign") => match (args.get(1), args.get(2)) {
            (Some(key_dir), Some(file)) => {
                match sign_file_hybrid(Path::new(key_dir), Path::new(file)) {
                    Ok(sig_path) => {
                        println!("Signed '{}' -> '{}'", file, sig_path.display());
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        1
                    }
                }
            }
            _ => {
                print_usage();
                2
            }
        },
        Some("verify") => match (args.get(1), args.get(2)) {
            (Some(pub_dir), Some(file)) => {
                match verify_file_hybrid(Path::new(pub_dir), Path::new(file)) {
                    Ok(report) => {
                        println!("Hybrid Post-Quantum Verification: {}", file);
                        println!("  SHA-256 Digest : {} ({})", report.file_sha256_hex, ok_str(report.sha256_ok));
                        println!("  PQ Signature   : {} ({})", report.pq_alg, ok_str(report.pq_ok));
                        match report.classical_ok {
                            Some(ok) => println!("  Classical Sig  : {} ({})", report.classical_alg, ok_str(ok)),
                            None => println!("  Classical Sig  : none"),
                        }
                        if report.is_valid() {
                            println!("VERDICT: TRUSTED");
                            0
                        } else {
                            eprintln!("VERDICT: REJECTED (TAMPERED OR INVALID SIGNATURE)");
                            1
                        }
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        1
                    }
                }
            }
            _ => {
                print_usage();
                2
            }
        },
        _ => {
            print_usage();
            0
        }
    };
    process::exit(code);
}

fn ok_str(b: bool) -> &'static str {
    if b { "PASS" } else { "FAIL" }
}

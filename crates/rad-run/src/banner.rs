use std::io::{self, Write};
use std::thread;
use std::time::Duration;

/// Chunky 3D ANSI Shadow block-graffiti logo for Project RAD (static string).
pub const PROJECT_RAD_BBS_BANNER: &str = concat!(
    "\n",
    "\x1b[1;36m░░▒▒▓▓████████████████████████████████████████████████████████████████████████████████▓▓▒▒░░\x1b[0m\n",
    "\x1b[1;96m██████╗ ██████╗  ██████╗      ██╗███████╗ ██████╗████████╗    ██████╗  █████╗ ██████╗ \x1b[0m\n",
    "\x1b[1;36m██╔══██╗██╔══██╗██╔═══██╗     ██║██╔════╝██╔════╝╚══██╔══╝    ██╔══██╗██╔══██╗██╔══██╗\x1b[0m\n",
    "\x1b[1;94m██████╔╝██████╔╝██║   ██║     ██║█████╗  ██║        ██║       ██████╔╝███████║██║  ██║\x1b[0m\n",
    "\x1b[1;95m██╔═══╝ ██╔══██╗██║   ██║██   ██║██╔══╝  ██║        ██║       ██╔══██╗██╔══██║██║  ██║\x1b[0m\n",
    "\x1b[1;35m██║     ██║  ██║╚██████╔╝╚█████╔╝███████╗╚██████╗   ██║       ██║  ██║██║  ██║██████╔╝\x1b[0m\n",
    "\x1b[1;93m╚═╝     ╚═╝  ╚═╝ ╚═════╝  ╚════╝ ╚══════╝ ╚═════╝   ╚═╝       ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ \x1b[0m\n",
    "\x1b[1;36m░░▒▒▓▓\x1b[1;97m   [ v0.0.1-alpha ]   POST-QUANTUM • ZERO-TRUST • AI & CRYPTO USB OS   \x1b[1;36m▓▓▒▒░░\x1b[0m\n"
);

/// Play the retro ANSI BBS boot animation sequence in the terminal (`rad-run boot-splash`).
pub fn play_boot_animation(fast: bool) {
    let line_delay = if fast { 0 } else { 70 };
    let step_delay = if fast { 0 } else { 140 };

    let lines = [
        "\x1b[1;36m░░▒▒▓▓████████████████████████████████████████████████████████████████████████████████▓▓▒▒░░\x1b[0m",
        "\x1b[1;96m██████╗ ██████╗  ██████╗      ██╗███████╗ ██████╗████████╗    ██████╗  █████╗ ██████╗ \x1b[0m",
        "\x1b[1;36m██╔══██╗██╔══██╗██╔═══██╗     ██║██╔════╝██╔════╝╚══██╔══╝    ██╔══██╗██╔══██╗██╔══██╗\x1b[0m",
        "\x1b[1;94m██████╔╝██████╔╝██║   ██║     ██║█████╗  ██║        ██║       ██████╔╝███████║██║  ██║\x1b[0m",
        "\x1b[1;95m██╔═══╝ ██╔══██╗██║   ██║██   ██║██╔══╝  ██║        ██║       ██╔══██╗██╔══██║██║  ██║\x1b[0m",
        "\x1b[1;35m██║     ██║  ██║╚██████╔╝╚█████╔╝███████╗╚██████╗   ██║       ██║  ██║██║  ██║██████╔╝\x1b[0m",
        "\x1b[1;93m╚═╝     ╚═╝  ╚═╝ ╚═════╝  ╚════╝ ╚══════╝ ╚═════╝   ╚═╝       ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ \x1b[0m",
        "\x1b[1;36m░░▒▒▓▓\x1b[1;97m   [ v0.0.1-alpha ]   POST-QUANTUM • ZERO-TRUST • AI & CRYPTO USB OS   \x1b[1;36m▓▓▒▒░░\x1b[0m",
    ];

    println!();
    for line in lines {
        println!("{}", line);
        let _ = io::stdout().flush();
        if line_delay > 0 {
            thread::sleep(Duration::from_millis(line_delay));
        }
    }

    let checks = [
        "Verifying dm-verity Immutable Root Hash",
        "Loading Hybrid Post-Quantum Keys (WOTS+ / Ed25519)",
        "Activating Landlock LSM + Bubblewrap Zero-Trust Engine",
        "Initializing AI-Agent Sandbox & x402 Crypto Vault Guard",
    ];

    println!();
    for (idx, msg) in checks.iter().enumerate() {
        let pct = (idx + 1) * 25;
        let filled = (idx + 1) * 5;
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(20 - filled));
        println!(
            "  \x1b[1;96m[{}]\x1b[0m {:>3}%  {:<56} \x1b[1;92m[OK]\x1b[0m",
            bar, pct, msg
        );
        let _ = io::stdout().flush();
        if step_delay > 0 {
            thread::sleep(Duration::from_millis(step_delay));
        }
    }
    println!("\n  \x1b[1;97mProject RAD OS ready.\x1b[0m\n");
}

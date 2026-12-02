use std::io::{self, Write};
use std::thread;
use std::time::Duration;

/// 80s Neon Graffiti-Style "TOTALLY RADICAL!" ASCII Banner for `rad` help menu.
pub const TOTALLY_RADICAL_BANNER: &str = concat!(
    "\n",
    "\x1b[1;95m░░▒▒▓▓████████████████████████████████████████████████████████████████████████████▓▓▒▒░░\x1b[0m\n",
    "\x1b[1;96m  ______ ____  ______ ___    __    __    __  __   ____  ___    ____  ______________    __ \x1b[0m\n",
    "\x1b[1;94m /_  __// __ \\/_  __//   |  / /   / /    \\ \\/ /  / __ \\/   |  / __ \\/  _/ ____/   |  / / \x1b[0m\n",
    "\x1b[1;95m  / /  / / / / / /  / /| | / /   / /      \\  /  / /_/ / /| | / / / // // /   / /| | / /  \x1b[0m\n",
    "\x1b[1;35m / /  / /_/ / / /  / ___ |/ /___/ /___    / /  / _, _/ ___ |/ /_/ // // /___/ ___ |/ /___\x1b[0m\n",
    "\x1b[1;93m/_/   \\____/ /_/  /_/  |_/_____/_____/   /_/  /_/ |_/_/  |_/_____/___/\\____/_/  |_/_____/\x1b[0m\n",
    "\x1b[1;96m░░▒▒▓▓\x1b[1;97m      PROJECT RAD OS v0.0.1-alpha  •  80s VIBES, QUANTUM-ERA SECURITY      \x1b[1;96m▓▓▒▒░░\x1b[0m\n"
);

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

/// Undocumented ultra-secret 1987 retro ASCII meme easter egg (`rad --1987`).
pub fn play_secret_1987(fast: bool) {
    let frames = [
        r#"
       \o/   ♪ NEVER GONNA GIVE YOUR KEYS UP ♪
        |
       / \
"#,
        r#"
       _o_   ♪ NEVER GONNA LET YOUR SANDBOX DOWN ♪
        |
       / \
"#,
        r#"
       \o_   ♪ NEVER GONNA RUN AROUND AND LEAK YOUR $HOME ♪
        |
       < \
"#,
        r#"
       _o/   ♪ ZERO-TRUST FOREVER — STAY TOTALLY RADICAL! ♪
        |
       / >
"#,
    ];
    let delay = if fast { 0 } else { 420 };
    println!("\x1b[1;95m░░▒▒▓▓  SECRET TRANSMISSION // YEAR 1987 UNLOCKED  ▓▓▒▒░░\x1b[0m");
    for (i, frame) in frames.iter().enumerate() {
        let color = match i % 4 {
            0 => "\x1b[1;96m",
            1 => "\x1b[1;95m",
            2 => "\x1b[1;93m",
            _ => "\x1b[1;92m",
        };
        println!("{}{}\x1b[0m", color, frame);
        let _ = io::stdout().flush();
        if delay > 0 {
            thread::sleep(Duration::from_millis(delay));
        }
    }
}

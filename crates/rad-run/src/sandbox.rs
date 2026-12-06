use crate::landlock::enforce_landlock_paths;
use crate::profiles::AppSandboxPaths;
use crate::router::ExecutionPlan;
use std::io;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub allow_network: bool,
    pub dry_run: bool,
    pub ai_agent_mode: bool,
    pub enforce_landlock: bool,
    pub ro_workspace: Option<PathBuf>,
    pub persistent_paths: Option<AppSandboxPaths>,
}

/// Build a Zero-Trust Bubblewrap (`bwrap`) command around the target execution plan.
///
/// Security defaults:
/// - Network namespace UNSHARED (zero outbound/inbound traffic unless `allow_network == true`)
/// - PID, IPC, UTS, and cgroup namespaces isolated
/// - `--die-with-parent` & `--new-session` (blocks TIOCSTI terminal escape attacks)
/// - Host `/home`, SSH keys, browser profiles, and credentials are completely hidden
/// - Read-only system runtime mounts + ephemeral `/tmp` and isolated `/home/rad`
/// - Windows apps receive isolated `WINEPREFIX=/home/rad/.wine` and `WINEDLLOVERRIDES=winemenubuilder.exe=d`
/// - AI-Agent mode mounts an optional workspace strictly read-only at `/workspace`
pub fn build_bwrap_command(
    host_target: &Path,
    sandbox_target_path: &str,
    plan: &ExecutionPlan,
    cfg: &SandboxConfig,
) -> io::Result<Command> {
    let canonical = host_target.canonicalize()?;

    let mut cmd = Command::new("bwrap");
    cmd.args(["--unshare-all", "--die-with-parent", "--new-session"]);

    if cfg.allow_network {
        cmd.arg("--share-net");
    }

    // Minimal read-only host OS runtime paths
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"] {
        if Path::new(sys_dir).exists() {
            cmd.args(["--ro-bind", sys_dir, sys_dir]);
        }
    }

    cmd.args(["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]);

    // Isolated app home: persistent per-app sandbox dir (e.g., Wine prefix) OR ephemeral tmpfs
    if let Some(ref paths) = cfg.persistent_paths {
        cmd.args([
            "--bind",
            paths.host_sandbox_home.to_str().unwrap_or("/tmp"),
            "/home/rad",
        ]);
    } else {
        cmd.args(["--tmpfs", "/home/rad"]);
    }

    // Optional read-only workspace mount (for AI-agent or code-analysis sandboxes)
    if let Some(ref ws) = cfg.ro_workspace {
        let ws_canon = ws.canonicalize()?;
        cmd.args([
            "--ro-bind",
            ws_canon.to_str().unwrap_or(""),
            "/workspace",
        ]);
    }

    cmd.args([
        "--dir", "/app",
        "--ro-bind",
        canonical.to_str().unwrap_or(""),
        sandbox_target_path,
        "--chdir",
        if cfg.ro_workspace.is_some() {
            "/workspace"
        } else {
            "/home/rad"
        },
        "--clearenv",
        "--setenv", "HOME", "/home/rad",
        "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin",
        "--setenv", "RAD_SANDBOX", "1",
    ]);

    if cfg.ai_agent_mode {
        cmd.args(["--setenv", "RAD_AI_AGENT_SANDBOX", "1"]);
    }

    if let Some(ref paths) = cfg.persistent_paths {
        cmd.args(["--setenv", "RAD_APP_ID", &paths.app_id]);
        if let Some(wp) = paths.wine_prefix_env {
            cmd.args([
                "--setenv", "WINEPREFIX", wp,
                "--setenv", "WINEDLLOVERRIDES", "winemenubuilder.exe=d",
                "--setenv", "DXVK_HUD", "0",
            ]);
        }
    }

    cmd.arg("--");
    for arg in &plan.command {
        cmd.arg(arg);
    }

    Ok(cmd)
}

pub fn execute_sandboxed(
    host_target: &Path,
    sandbox_target_path: &str,
    plan: &ExecutionPlan,
    cfg: &SandboxConfig,
) -> io::Result<ExitStatus> {
    let mut cmd = build_bwrap_command(host_target, sandbox_target_path, plan, cfg)?;

    if cfg.dry_run {
        println!("[DRY RUN] Sandbox command (Landlock={}):", cfg.enforce_landlock);
        let prog = cmd.get_program().to_string_lossy();
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        println!("  {} {}", prog, args.join(" "));
        return Ok(ExitStatus::default());
    }

    cmd.status()
}

/// Fallback native Linux Landlock execution when `bwrap` is unavailable: restricts
/// the child process before `exec` using Linux Landlock LSM path rules.
pub fn execute_with_native_landlock(
    cmd: &mut Command,
    ro_paths: &[String],
    rw_paths: &[String],
) -> io::Result<ExitStatus> {
    #[cfg(unix)]
    {
        let ro_owned = ro_paths.to_vec();
        let rw_owned = rw_paths.to_vec();
        unsafe {
            cmd.pre_exec(move || {
                let ro_refs: Vec<&str> = ro_owned.iter().map(|s| s.as_str()).collect();
                let rw_refs: Vec<&str> = rw_owned.iter().map(|s| s.as_str()).collect();
                let _ = enforce_landlock_paths(&ro_refs, &rw_refs);
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = (ro_paths, rw_paths);

    cmd.status()
}

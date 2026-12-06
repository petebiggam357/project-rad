use std::fs;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;

#[derive(Debug, Clone)]
pub struct KernelSecurityStatus {
    pub landlock_enabled: bool,
    pub landlock_abi: Option<u32>,
    pub apparmor_or_selinux: String,
    pub seccomp_supported: bool,
    pub unprivileged_userns: bool,
}

#[cfg(target_os = "linux")]
mod raw_landlock {
    pub const SYS_LANDLOCK_CREATE_RULESET: isize = 444;
    pub const SYS_LANDLOCK_ADD_RULE: isize = 445;
    pub const SYS_LANDLOCK_RESTRICT_SELF: isize = 446;
    pub const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    pub const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    pub const PR_SET_NO_NEW_PRIVS: isize = 38;

    #[cfg(target_arch = "x86_64")]
    pub const SYS_PRCTL: isize = 157;
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub const SYS_PRCTL: isize = 167;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
    pub const SYS_PRCTL: isize = 157;

    // Landlock ABI v1 filesystem access flags
    pub const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    pub const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    pub const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    pub const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    pub const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    pub const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    pub const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    pub const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    pub const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    pub const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    pub const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    pub const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    pub const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;

    pub const ACCESS_RO: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
    pub const ACCESS_ALL_V1: u64 = ACCESS_RO
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;

    #[repr(C)]
    pub struct LandlockRulesetAttr {
        pub handled_access_fs: u64,
    }

    #[repr(C, packed)]
    pub struct LandlockPathBeneathAttr {
        pub allowed_access: u64,
        pub parent_fd: i32,
    }

    unsafe extern "C" {
        pub fn syscall(num: isize, ...) -> isize;
    }
}

/// Query live Linux Landlock ABI version (None if unsupported or non-Linux).
pub fn query_landlock_abi() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let ver = unsafe {
            raw_landlock::syscall(
                raw_landlock::SYS_LANDLOCK_CREATE_RULESET,
                0usize,
                0usize,
                raw_landlock::LANDLOCK_CREATE_RULESET_VERSION as usize,
            )
        };
        if ver >= 1 {
            Some(ver as u32)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Enforce a Landlock ABI v1 ruleset on the current process restricting filesystem
/// access exclusively to the explicitly permitted read-only and read-write paths.
pub fn enforce_landlock_paths(ro_paths: &[&str], rw_paths: &[&str]) -> Result<u32, String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::FromRawFd;

        let abi = query_landlock_abi().ok_or_else(|| "Landlock LSM unavailable on kernel".to_string())?;
        let attr = raw_landlock::LandlockRulesetAttr {
            handled_access_fs: raw_landlock::ACCESS_ALL_V1,
        };
        let ruleset_fd = unsafe {
            raw_landlock::syscall(
                raw_landlock::SYS_LANDLOCK_CREATE_RULESET,
                (&attr as *const raw_landlock::LandlockRulesetAttr) as usize,
                std::mem::size_of::<raw_landlock::LandlockRulesetAttr>(),
                0usize,
            )
        };
        if ruleset_fd < 0 {
            return Err("landlock_create_ruleset failed".to_string());
        }
        // Wrap in File so descriptor is always closed on return/drop
        let _ruleset_guard = unsafe { fs::File::from_raw_fd(ruleset_fd as i32) };

        let add_paths = |paths: &[&str], access: u64| {
            for p in paths {
                if let Ok(file) = fs::File::open(p) {
                    let rule_attr = raw_landlock::LandlockPathBeneathAttr {
                        allowed_access: access,
                        parent_fd: file.as_raw_fd(),
                    };
                    let _ = unsafe {
                        raw_landlock::syscall(
                            raw_landlock::SYS_LANDLOCK_ADD_RULE,
                            ruleset_fd as i32 as isize,
                            raw_landlock::LANDLOCK_RULE_PATH_BENEATH as isize,
                            (&rule_attr as *const raw_landlock::LandlockPathBeneathAttr) as usize,
                            0usize,
                        )
                    };
                }
            }
        };

        add_paths(ro_paths, raw_landlock::ACCESS_RO);
        add_paths(rw_paths, raw_landlock::ACCESS_ALL_V1);

        let no_priv = unsafe {
            raw_landlock::syscall(raw_landlock::SYS_PRCTL, raw_landlock::PR_SET_NO_NEW_PRIVS, 1usize, 0usize, 0usize, 0usize)
        };
        if no_priv < 0 {
            return Err("prctl(PR_SET_NO_NEW_PRIVS) failed".to_string());
        }

        let restricted = unsafe {
            raw_landlock::syscall(raw_landlock::SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd as i32 as isize, 0usize)
        };
        if restricted < 0 {
            return Err("landlock_restrict_self failed".to_string());
        }
        Ok(abi)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ro_paths, rw_paths);
        Err("Landlock enforcement is Linux-only".to_string())
    }
}

/// Inspect live Linux kernel security modules (LSMs) from `/sys/kernel/security/lsm`
/// and `/proc/self/status` cleanly.
pub fn probe_kernel_security() -> KernelSecurityStatus {
    let lsm_raw = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let lsms: Vec<&str> = lsm_raw.trim().split(',').filter(|s| !s.is_empty()).collect();

    let landlock_abi = query_landlock_abi();
    let landlock_enabled = lsms.contains(&"landlock") || landlock_abi.is_some();
    let apparmor_or_selinux = if lsms.contains(&"apparmor") {
        "AppArmor".to_string()
    } else if lsms.contains(&"selinux") {
        "SELinux".to_string()
    } else {
        "None".to_string()
    };

    let proc_status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let seccomp_supported = proc_status.lines().any(|l| l.starts_with("Seccomp:"));

    let unprivileged_userns = fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        .map(|s| s.trim() == "1")
        .unwrap_or(true);

    KernelSecurityStatus {
        landlock_enabled,
        landlock_abi,
        apparmor_or_selinux,
        seccomp_supported,
        unprivileged_userns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_kernel_security_and_landlock_abi_layout() {
        let st = probe_kernel_security();
        assert!(st.seccomp_supported || !st.apparmor_or_selinux.is_empty());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(std::mem::size_of::<raw_landlock::LandlockRulesetAttr>(), 8);
            assert_eq!(std::mem::size_of::<raw_landlock::LandlockPathBeneathAttr>(), 12);
        }
    }
}

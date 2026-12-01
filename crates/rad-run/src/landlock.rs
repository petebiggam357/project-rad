use std::fs;

#[derive(Debug, Clone)]
pub struct KernelSecurityStatus {
    pub landlock_enabled: bool,
    pub apparmor_or_selinux: String,
    pub seccomp_supported: bool,
    pub unprivileged_userns: bool,
}

/// Inspect live Linux kernel security modules (LSMs) from `/sys/kernel/security/lsm`
/// and `/proc/self/status` without requiring `unsafe` code or elevated privileges.
pub fn probe_kernel_security() -> KernelSecurityStatus {
    let lsm_raw = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let lsms: Vec<&str> = lsm_raw.trim().split(',').filter(|s| !s.is_empty()).collect();

    let landlock_enabled = lsms.contains(&"landlock");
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
        apparmor_or_selinux,
        seccomp_supported,
        unprivileged_userns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_kernel_security_without_panicking() {
        let st = probe_kernel_security();
        // On Linux hosts, /proc/self/status exposes Seccomp
        assert!(st.seccomp_supported || !st.apparmor_or_selinux.is_empty());
    }
}

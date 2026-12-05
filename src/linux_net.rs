//! Linux network configuration used after OpenVPN3 reports CONNECTED.
//!
//! OpenVPN3 creates and configures the TUN device itself. SecureLink's private
//! `app` ACL is not understood by the core, so the Rust control plane installs
//! those destinations as host routes after the interface exists. DNS is handled
//! separately because the core's native Linux TUN path does not update the
//! system resolver.

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const RESOLV_CONF: &str = "/etc/resolv.conf";
const DNS_LOCK: &str = "/run/xmu_secure_link-resolv.lock";
pub(crate) const MANAGED_BEGIN: &str = "# BEGIN xmu_secure_link managed DNS";
const MANAGED_END: &str = "# END xmu_secure_link managed DNS";

#[derive(Debug, Default)]
pub struct RouteApplyOutcome {
    pub installed: Vec<String>,
    pub already_present: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddRouteResult {
    Added,
    AlreadyPresent,
    Failed,
}

/// Install IPv4 routes through the OpenVPN interface.
///
/// `iproute2` is intentionally used instead of hand-written netlink packets:
/// it is ubiquitous on desktop distributions and gives deterministic error
/// messages. Only routes that this invocation actually added are returned for
/// cleanup; a pre-existing route is never treated as ours.
pub fn install_routes(
    routes: &[String],
    interface: &str,
    gateway: &str,
) -> Result<RouteApplyOutcome> {
    if routes.is_empty() {
        return Ok(RouteApplyOutcome::default());
    }

    let mut outcome = RouteApplyOutcome::default();
    for cidr in routes {
        match add_route(cidr, gateway, interface) {
            Ok(AddRouteResult::Added) => {
                outcome.installed.push(cidr.clone());
                println!("[route]   + {cidr} -> {interface}");
            }
            Ok(AddRouteResult::AlreadyPresent) => {
                outcome.already_present += 1;
                println!("[route]   = {cidr} (already present)");
            }
            Ok(AddRouteResult::Failed) => outcome.failed += 1,
            Err(err) => {
                outcome.failed += 1;
                eprintln!("[route]   ! {cidr}: {err:#}");
            }
        }
    }

    if outcome.installed.is_empty() && outcome.already_present == 0 {
        bail!(
            "failed to install any Linux split-tunnel routes through {interface}; \
             ensure iproute2 is installed and the VPN interface/gateway are valid"
        );
    }
    Ok(outcome)
}

fn add_route(cidr: &str, gateway: &str, interface: &str) -> Result<AddRouteResult> {
    let args = ["-4", "route", "add", cidr, "via", gateway, "dev", interface];
    let output = run_ip(&args)?;
    if output.status.success() {
        return Ok(AddRouteResult::Added);
    }

    let detail = command_message(&output);
    if detail.contains("File exists")
        || detail.contains("already exists")
        || detail.contains("已存在")
    {
        return existing_route_matches(cidr, interface);
    }

    // Point-to-point configurations occasionally report the route gateway as
    // unreachable before the interface route is considered. `onlink` is the
    // standard iproute2 remedy and still pins the destination to the VPN TUN.
    if detail.contains("invalid gateway")
        || detail.contains("Network is unreachable")
        || detail.contains("Nexthop")
    {
        let retry_args = [
            "-4", "route", "add", cidr, "via", gateway, "dev", interface, "onlink",
        ];
        let retry = run_ip(&retry_args)?;
        if retry.status.success() {
            return Ok(AddRouteResult::Added);
        }
        let retry_detail = command_message(&retry);
        if retry_detail.contains("File exists")
            || retry_detail.contains("already exists")
            || retry_detail.contains("已存在")
        {
            return existing_route_matches(cidr, interface);
        }
        eprintln!("[route]   ! {cidr}: {retry_detail}");
        return Ok(AddRouteResult::Failed);
    }

    eprintln!("[route]   ! {cidr}: {detail}");
    Ok(AddRouteResult::Failed)
}

fn existing_route_matches(cidr: &str, interface: &str) -> Result<AddRouteResult> {
    let output = run_ip(&["-4", "route", "show", "exact", cidr])?;
    if !output.status.success() {
        return Ok(AddRouteResult::Failed);
    }
    let routes = String::from_utf8_lossy(&output.stdout);
    if route_output_uses_interface(&routes, interface) {
        Ok(AddRouteResult::AlreadyPresent)
    } else {
        eprintln!("[route]   ! {cidr}: a conflicting route already exists outside {interface}");
        Ok(AddRouteResult::Failed)
    }
}

fn route_output_uses_interface(output: &str, interface: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .any(|pair| pair[0] == "dev" && pair[1] == interface)
    })
}

fn run_ip(args: &[&str]) -> Result<Output> {
    Command::new("ip")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("failed to run ip {}", args.join(" ")))
}

fn command_message(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout;
    }
    format!("ip exited with {}", output.status)
}

/// Remove only routes previously returned by [`install_routes`].
pub fn remove_routes(cidrs: &[String], interface: &str, gateway: &str) -> usize {
    let mut removed = 0;
    for cidr in cidrs {
        let exact = ["-4", "route", "del", cidr, "via", gateway, "dev", interface];
        let device_only = ["-4", "route", "del", cidr, "dev", interface];
        let success = run_ip(&exact)
            .map(|out| out.status.success())
            .unwrap_or(false)
            || run_ip(&device_only)
                .map(|out| out.status.success())
                .unwrap_or(false);
        if success {
            removed += 1;
        }
    }
    removed
}

/// Verify that every pushed resolver has a route through the VPN interface
/// before changing system DNS. This prevents a partial route setup from
/// leaving the machine with a resolver that cannot be reached.
pub fn resolvers_route_via_vpn(interface: &str, servers: &[String]) -> bool {
    servers.iter().all(|server| {
        run_ip(&["-4", "route", "get", server])
            .map(|output| {
                output.status.success()
                    && route_output_uses_interface(
                        &String::from_utf8_lossy(&output.stdout),
                        interface,
                    )
            })
            .unwrap_or(false)
    })
}

/// DNS configuration whose lifetime tracks the VPN session.
///
/// systemd-resolved is preferred because its per-link state can be reverted
/// without touching the rest of the resolver configuration. The fallback edits
/// only a marked block in an ordinary `/etc/resolv.conf` and never overwrites a
/// file changed by DHCP while the tunnel is active.
pub struct DnsConfig {
    interface: String,
    backend: DnsBackend,
    restored: bool,
}

enum DnsBackend {
    Resolved,
    File { path: PathBuf, lock: File },
}

impl DnsConfig {
    pub fn apply(interface: &str, servers: &[String]) -> Result<Option<Self>> {
        if servers.is_empty() {
            println!("[dns] server pushed no DNS resolver; leaving system DNS unchanged");
            return Ok(None);
        }

        if resolved_available() {
            return match apply_resolved(interface, servers) {
                Ok(()) => {
                    println!(
                        "[dns] {interface}: {} via systemd-resolved",
                        servers.join(", ")
                    );
                    Ok(Some(Self {
                        interface: interface.to_string(),
                        backend: DnsBackend::Resolved,
                        restored: false,
                    }))
                }
                Err(err) => {
                    let _ = run_resolvectl(&["revert", interface]);
                    Err(err)
                }
            };
        }

        let path = Path::new(RESOLV_CONF);
        let metadata =
            fs::symlink_metadata(path).with_context(|| format!("cannot inspect {RESOLV_CONF}"))?;
        if metadata.file_type().is_symlink() {
            bail!(
                "cannot manage DNS: {RESOLV_CONF} is a symlink and systemd-resolved \
                 is unavailable; configure the active resolver manager for interface {interface}"
            );
        }
        if !metadata.file_type().is_file() {
            bail!("cannot manage DNS: {RESOLV_CONF} is not a regular file");
        }

        let lock = open_dns_lock()?;
        apply_resolv_file(path, servers)?;
        println!(
            "[dns] {interface}: {} via managed {RESOLV_CONF} block",
            servers.join(", ")
        );
        Ok(Some(Self {
            interface: interface.to_string(),
            backend: DnsBackend::File {
                path: path.to_path_buf(),
                lock,
            },
            restored: false,
        }))
    }

    pub fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        let result = match &mut self.backend {
            DnsBackend::Resolved => run_resolvectl(&["revert", &self.interface]).map(|_| true),
            DnsBackend::File { path, lock } => restore_resolv_file(path, lock),
        };
        match result {
            Ok(true) => println!("[dns] restored system resolver configuration"),
            Ok(false) => {}
            Err(err) => eprintln!("[dns] failed to restore resolver configuration: {err:#}"),
        }
    }
}

/// Remove a stale marked resolver block left by SIGKILL/crash before any HTTPS
/// request is attempted. Without this, a previous hard exit could leave the VPN
/// DNS servers configured and prevent the next login from resolving the API.
pub fn recover_stale_resolv_config() {
    let path = Path::new(RESOLV_CONF);
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    if !content.contains(MANAGED_BEGIN) {
        return;
    }
    match open_dns_lock().and_then(|_lock| restore_resolv_file(path, &_lock).map(|_| ())) {
        Ok(()) => println!("[dns] recovered stale resolver configuration from a previous run"),
        Err(err) => eprintln!("[dns] failed to recover stale resolver configuration: {err:#}"),
    }
}

pub fn stale_resolv_config_present() -> bool {
    fs::read_to_string(RESOLV_CONF)
        .map(|content| content.contains(MANAGED_BEGIN))
        .unwrap_or(false)
}

pub fn preflight() {
    if !Path::new("/dev/net/tun").exists() {
        eprintln!(
            "[warn] /dev/net/tun is missing; load the tun module or expose the device before connecting"
        );
    }
    if Command::new("ip")
        .arg("-V")
        .env("LC_ALL", "C")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| !status.success())
        .unwrap_or(true)
    {
        eprintln!(
            "[warn] iproute2 `ip` command is unavailable; split-tunnel routes cannot be installed"
        );
    }
}

impl Drop for DnsConfig {
    fn drop(&mut self) {
        self.restore();
    }
}

fn resolved_available() -> bool {
    Command::new("resolvectl")
        .arg("status")
        .env("LC_ALL", "C")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn apply_resolved(interface: &str, servers: &[String]) -> Result<()> {
    let mut args = Vec::with_capacity(servers.len() + 2);
    args.push("dns");
    args.push(interface);
    args.extend(servers.iter().map(String::as_str));
    run_resolvectl(&args).context("failed to set per-link DNS with resolvectl")?;
    run_resolvectl(&["domain", interface, "~."])
        .context("failed to make the VPN DNS the default resolvectl route")?;
    Ok(())
}

fn run_resolvectl(args: &[&str]) -> Result<()> {
    let output = Command::new("resolvectl")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .context("failed to run resolvectl")?;
    if output.status.success() {
        return Ok(());
    }
    Err(anyhow!(
        "resolvectl {} failed: {}",
        args.join(" "),
        command_message(&output)
    ))
}

fn open_dns_lock() -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(DNS_LOCK)
        .with_context(|| format!("failed to open DNS lock {DNS_LOCK}"))?;
    let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to lock {DNS_LOCK}"));
    }
    Ok(file)
}

fn apply_resolv_file(path: &Path, servers: &[String]) -> Result<()> {
    let original =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let cleaned = strip_managed_block(&original)?;
    let updated = with_managed_block(&cleaned, servers);
    write_resolv_atomic(path, updated.as_bytes())
}

fn restore_resolv_file(path: &Path, lock: &File) -> Result<bool> {
    let _ = lock;
    let current =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    if !current.contains(MANAGED_BEGIN) {
        println!(
            "[dns] {RESOLV_CONF} changed while connected; leaving the current configuration intact"
        );
        return Ok(false);
    }
    let cleaned = strip_managed_block(&current)?;
    write_resolv_atomic(path, cleaned.as_bytes())?;
    Ok(true)
}

fn with_managed_block(original: &str, servers: &[String]) -> String {
    let mut out = String::new();
    out.push_str(MANAGED_BEGIN);
    out.push('\n');
    for server in servers {
        out.push_str("nameserver ");
        out.push_str(server);
        out.push('\n');
    }
    out.push_str(MANAGED_END);
    out.push('\n');
    if !original.is_empty() {
        out.push_str(original);
    }
    out
}

fn strip_managed_block(content: &str) -> Result<String> {
    let Some(begin) = content.find(MANAGED_BEGIN) else {
        return Ok(content.to_string());
    };
    if begin > 0 && !content[..begin].ends_with('\n') {
        bail!("malformed xmu_secure_link DNS marker");
    }
    let Some(relative_end) = content[begin..].find(MANAGED_END) else {
        bail!("found DNS start marker without end marker in {RESOLV_CONF}");
    };
    let mut end = begin + relative_end + MANAGED_END.len();
    if content[end..].starts_with("\r\n") {
        end += 2;
    } else if content[end..].starts_with('\n') {
        end += 1;
    }
    let mut out = String::with_capacity(content.len() - (end - begin));
    out.push_str(&content[..begin]);
    out.push_str(&content[end..]);
    Ok(out)
}

fn write_resolv_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let metadata =
        fs::metadata(path).with_context(|| format!("failed to inspect {}", path.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?;
    let tmp = parent.join(format!(
        ".{}.xmu_secure_link.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("resolv.conf"),
        std::process::id()
    ));

    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("failed to create {}", tmp.display()))?;
        file.write_all(content)
            .with_context(|| format!("failed to write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync {}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(metadata.mode() & 0o777))?;
        let tmp_c = CString::new(tmp.as_os_str().as_bytes())?;
        if unsafe { libc::chown(tmp_c.as_ptr(), metadata.uid(), metadata.gid()) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to preserve ownership of {}", tmp.display()));
        }
        fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn managed_resolv_block_is_inserted_and_removed() {
        let original = "search xmu.edu.cn\nnameserver 192.168.1.1\n";
        let updated = with_managed_block(
            original,
            &["210.34.0.18".to_string(), "210.34.0.14".to_string()],
        );
        assert!(updated.starts_with(MANAGED_BEGIN));
        assert!(updated.contains("nameserver 210.34.0.18"));
        assert_eq!(strip_managed_block(&updated).unwrap(), original);

        let without_trailing_newline = "nameserver 192.168.1.1";
        let updated = with_managed_block(without_trailing_newline, &["10.0.0.1".to_string()]);
        assert_eq!(
            strip_managed_block(&updated).unwrap(),
            without_trailing_newline
        );
    }

    #[test]
    fn stale_block_is_replaced_without_losing_other_content() {
        let content = with_managed_block(
            "# managed by dhcpcd\nnameserver 192.168.10.1\n",
            &["10.0.0.1".to_string()],
        );
        let cleaned = strip_managed_block(&content).unwrap();
        let replaced = with_managed_block(&cleaned, &["210.34.0.18".to_string()]);
        assert!(!replaced.contains("nameserver 10.0.0.1"));
        assert!(replaced.contains("210.34.0.18"));
        assert!(replaced.contains("nameserver 192.168.10.1"));
    }

    #[test]
    fn malformed_marker_is_rejected() {
        let content = format!("{MANAGED_BEGIN}\nnameserver 10.0.0.1\n");
        assert!(strip_managed_block(&content).is_err());
    }

    #[test]
    fn external_dhcp_rewrite_is_not_overwritten() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "xmu-secure-link-dhcp-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("resolv.conf");
        let rewritten = "# rewritten by dhcpcd\nnameserver 192.168.1.1\n";
        fs::write(&path, rewritten).unwrap();
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();

        assert!(!restore_resolv_file(&path, &lock).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), rewritten);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn existing_route_must_use_the_vpn_interface() {
        let route = "121.192.180.236 dev tun0 via 172.18.80.1\n";
        assert!(route_output_uses_interface(route, "tun0"));
        assert!(!route_output_uses_interface(route, "wlan0"));

        let route_get = "210.34.0.18 dev tun0 src 172.18.82.116 uid 0\n";
        assert!(route_output_uses_interface(route_get, "tun0"));
    }

    #[test]
    fn resolv_file_round_trip_preserves_original() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "xmu-secure-link-resolv-test-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("resolv.conf");
        let original = "# dhcpcd\nnameserver 192.168.10.1\n";
        fs::write(&path, original).unwrap();
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();

        apply_resolv_file(&path, &["210.34.0.18".to_string()]).unwrap();
        let applied = fs::read_to_string(&path).unwrap();
        assert!(applied.contains(MANAGED_BEGIN));
        assert!(applied.contains("nameserver 210.34.0.18"));
        assert!(restore_resolv_file(&path, &lock).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), original);

        fs::remove_dir_all(dir).unwrap();
    }
}

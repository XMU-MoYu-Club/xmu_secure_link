//! On-demand privileged network helper for Linux.
//!
//! The main application stays unprivileged. OpenVPN3's Linux TunBuilder path
//! asks this helper to create/configure the TUN and hands the resulting fd back
//! through `SCM_RIGHTS`. The helper also owns SecureLink-specific ACL routes,
//! DNS configuration, and cleanup.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::linux_net;

pub const SOCKET_PATH: &str = "/var/run/xmu_secure_link_agent.sock";
const STATE_PATH: &str = "/var/run/xmu_secure_link_agent.state";
const AGENT_BINARY: &str = "xmu_secure_link_agent";
const MAX_HEADER: usize = 64 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;

static STOP: AtomicBool = AtomicBool::new(false);
static WATCHED_CLIENT_PID: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" {
    fn ovpn_linux_tun_setup(
        tun_json: *const c_char,
        config_json: *const c_char,
        config_out: *mut *mut c_char,
        log_out: *mut *mut c_char,
        iface_out: *mut *mut c_char,
        error_out: *mut *mut c_char,
    ) -> i32;
    fn ovpn_linux_tun_destroy(log_out: *mut *mut c_char, error_out: *mut *mut c_char) -> i32;
    fn ovpn_string_free(value: *mut c_char);
}

pub struct AgentProcess {
    child: Option<Child>,
    owned: bool,
}

pub fn recover_stale_dns_if_needed() -> Result<()> {
    if !linux_net::stale_resolv_config_present() {
        return Ok(());
    }
    println!("[netcfg] recovering stale DNS state from a previous interrupted session");
    let helper = helper_path()?;
    let uid = unsafe { libc::getuid() };
    let status = if uid == 0 {
        Command::new(helper).arg("--recover-dns").status()?
    } else {
        Command::new("sudo")
            .arg(helper)
            .arg("--recover-dns")
            .status()?
    };
    if !status.success() {
        bail!("network helper failed to recover stale DNS state: {status}");
    }
    Ok(())
}

impl AgentProcess {
    /// Start the privileged network helper, requesting sudo only at this point.
    pub fn start() -> Result<Self> {
        if let Some(existing) = live_helper_state() {
            bail!(
                "the previous network helper is still active (helper pid {}, client pid {}, \
                 process state {}); close or resume the previous client before reconnecting",
                existing.helper_pid,
                existing.client_pid,
                existing.process_state
            );
        }
        if socket_responsive() {
            bail!(
                "{SOCKET_PATH} is already in use by another helper instance; \
                 stop the previous xmu_secure_link process first"
            );
        }

        let helper = helper_path()?;

        let uid = unsafe { libc::getuid() };
        let mut command = if uid == 0 {
            Command::new(&helper)
        } else if !std::io::stdin().is_terminal()
            && Command::new("pkexec")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        {
            let mut command = Command::new("pkexec");
            command.arg(&helper);
            command
        } else {
            let mut command = Command::new("sudo");
            command.arg(&helper);
            command
        };
        command
            .arg("--allow-uid")
            .arg(uid.to_string())
            .arg("--watch-pid")
            .arg(std::process::id().to_string())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        println!("[netcfg] requesting administrator privileges for the network helper...");
        let mut child = command
            .spawn()
            .with_context(|| format!("failed to start {}", helper.display()))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if socket_responsive() {
                println!("[netcfg] privileged network helper is ready");
                return Ok(Self {
                    child: Some(child),
                    owned: true,
                });
            }
            if let Some(status) = child.try_wait()? {
                bail!("network helper exited before becoming ready: {status}");
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                bail!("timed out waiting for network helper at {SOCKET_PATH}");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn add_routes(&self, routes: &[String]) -> Result<()> {
        let response = request("POST", "/add-routes", &json!({ "routes": routes }))?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("network helper did not install routes: {response}");
        }
        Ok(())
    }

    pub fn set_dns(&self, servers: &[String]) -> Result<()> {
        let response = request("POST", "/set-dns", &json!({ "servers": servers }))?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("network helper did not configure DNS: {response}");
        }
        Ok(())
    }

    /// Remove per-session DNS and routes while the VPN interface still exists.
    /// The caller then destroys OpenVPN's last TUN fd before shutting down the
    /// helper.
    pub fn cleanup_network(&self) -> Result<()> {
        let response = request_timeout(
            "POST",
            "/network-cleanup",
            &json!({}),
            Duration::from_secs(30),
        )?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("network helper did not clean up network state: {response}");
        }
        Ok(())
    }

    pub fn shutdown(&mut self) {
        if !self.owned {
            return;
        }
        let _ = request_timeout("POST", "/shutdown", &json!({}), Duration::from_secs(5));
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                    Err(_) => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn helper_path() -> Result<std::path::PathBuf> {
    let exe = std::env::current_exe().context("cannot locate the current executable")?;
    let helper = exe
        .parent()
        .ok_or_else(|| anyhow!("current executable has no parent directory"))?
        .join(AGENT_BINARY);
    if !helper.is_file() {
        bail!(
            "network helper {} is missing; rebuild the release package",
            helper.display()
        );
    }
    Ok(helper)
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn socket_responsive() -> bool {
    request_timeout("POST", "/ping", &json!({}), Duration::from_secs(1))
        .map(|value| value.get("ok").and_then(Value::as_bool) == Some(true))
        .unwrap_or(false)
}

fn request(method: &str, path: &str, body: &Value) -> Result<Value> {
    request_timeout(method, path, body, Duration::from_secs(60))
}

fn request_timeout(method: &str, path: &str, body: &Value, timeout: Duration) -> Result<Value> {
    let mut stream = UnixStream::connect(SOCKET_PATH)
        .with_context(|| format!("cannot connect to network helper at {SOCKET_PATH}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let data = serde_json::to_vec(body)?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        data.len()
    )?;
    stream.write_all(&data)?;
    stream.flush()?;
    stream.shutdown(Shutdown::Write)?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    parse_http_response(&response)
}

fn parse_http_response(response: &[u8]) -> Result<Value> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("network helper returned a malformed HTTP response"))?;
    let headers = std::str::from_utf8(&response[..split])?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("network helper response has no HTTP status"))?;
    let body = &response[split + 4..];
    if status != 200 {
        bail!(
            "network helper HTTP {status}: {}",
            String::from_utf8_lossy(body).trim()
        );
    }
    serde_json::from_slice(body).context("network helper returned invalid JSON")
}

#[derive(Default)]
struct AgentState {
    tun: Option<TunState>,
}

struct TunState {
    iface: String,
    gateway: String,
    routes: Vec<String>,
    dns: Option<linux_net::DnsConfig>,
}

impl AgentState {
    fn cleanup(&mut self) {
        if let Some(mut tun) = self.tun.take() {
            tun.cleanup();
        }
    }
}

impl TunState {
    fn cleanup_network(&mut self) {
        if let Some(mut dns) = self.dns.take() {
            dns.restore();
        }
        if !self.routes.is_empty() {
            let removed = linux_net::remove_routes(&self.routes, &self.iface, &self.gateway);
            println!(
                "[netcfg] removed {removed}/{} split-tunnel and resolver route(s)",
                self.routes.len()
            );
            self.routes.clear();
        }
    }

    fn cleanup(&mut self) {
        self.cleanup_network();
        unsafe {
            let mut log = std::ptr::null_mut();
            let mut error = std::ptr::null_mut();
            let rc = ovpn_linux_tun_destroy(&mut log, &mut error);
            print_helper_message("destroy", log, error, rc);
        }
    }
}

pub fn run_helper(allow_uid: u32, watch_pid: i32) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("the network helper must run as root");
    }
    WATCHED_CLIENT_PID.store(watch_pid, Ordering::Relaxed);
    install_signal_handlers(watch_pid);
    check_tun_access()?;
    STOP.store(false, Ordering::Relaxed);

    let path = Path::new(SOCKET_PATH);
    remove_stale_socket(path)?;
    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind network helper socket {SOCKET_PATH}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    write_helper_state(watch_pid)?;
    let _state_guard = HelperStateGuard;
    listener.set_nonblocking(true)?;

    std::thread::spawn(move || watch_process(watch_pid));
    let state = Arc::new(Mutex::new(AgentState::default()));
    println!("[netcfg-agent] ready at {SOCKET_PATH} for uid {allow_uid}");

    while !STOP.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(err) = handle_client(stream, allow_uid, watch_pid, &state) {
                    eprintln!("[netcfg-agent] request failed: {err:#}");
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(err) => {
                state.lock().unwrap().cleanup();
                return Err(err).context("network helper accept failed");
            }
        }
    }

    state.lock().unwrap().cleanup();
    let _ = fs::remove_file(path);
    Ok(())
}

struct HelperStateGuard;

impl Drop for HelperStateGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(STATE_PATH);
    }
}

struct HelperState {
    helper_pid: i32,
    client_pid: i32,
    process_state: char,
}

fn write_helper_state(client_pid: i32) -> Result<()> {
    let encoded = serde_json::to_vec(&json!({
        "helper_pid": std::process::id(),
        "client_pid": client_pid,
    }))?;
    let tmp = format!("{STATE_PATH}.{}", std::process::id());
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("failed to create helper state {tmp}"))?;
        file.write_all(&encoded)
            .with_context(|| format!("failed to write helper state {tmp}"))?;
        file.sync_all()
            .with_context(|| format!("failed to sync helper state {tmp}"))?;
        fs::rename(&tmp, STATE_PATH)
            .with_context(|| format!("failed to publish helper state {STATE_PATH}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn live_helper_state() -> Option<HelperState> {
    let value: Value = serde_json::from_slice(&fs::read(STATE_PATH).ok()?).ok()?;
    let helper_pid = value.get("helper_pid")?.as_i64()?.try_into().ok()?;
    let client_pid = value.get("client_pid")?.as_i64()?.try_into().ok()?;
    if helper_pid <= 1 {
        return None;
    }
    let proc_dir = format!("/proc/{helper_pid}");
    let exe = fs::read_link(format!("{proc_dir}/exe")).ok()?;
    if exe.file_name().and_then(|name| name.to_str()) != Some(AGENT_BINARY) {
        return None;
    }
    let stat = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
    let after_name = &stat[stat.rfind(')')? + 1..];
    let process_state = after_name.split_whitespace().next()?.chars().next()?;
    Some(HelperState {
        helper_pid,
        client_pid,
        process_state,
    })
}

#[repr(C)]
struct TunIfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: libc::c_short,
    _padding: [u8; 22],
}

fn check_tun_access() -> Result<()> {
    const TUN_PATH: &str = "/dev/net/tun";
    if !Path::new(TUN_PATH).exists() {
        bail!(
            "{TUN_PATH} is missing in the network helper namespace; \
             load the tun module or expose the device to the sandbox/container"
        );
    }

    let path = CString::new(TUN_PATH)?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        bail!("cannot open {TUN_PATH} as root helper: {err}");
    }
    let mut request = TunIfReq {
        name: [0; libc::IFNAMSIZ],
        flags: (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short,
        _padding: [0; 22],
    };
    let rc = unsafe { libc::ioctl(fd, libc::TUNSETIFF, &mut request) };
    let error = if rc < 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(fd);
    }
    if let Some(err) = error {
        bail!(
            "network helper cannot create a TUN interface: {err}. \
             root exists but the current user/network namespace lacks CAP_NET_ADMIN; \
             run the client outside a restricted container or sandbox"
        );
    }
    Ok(())
}

fn remove_stale_socket(path: &Path) -> Result<()> {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if !metadata.file_type().is_socket() {
        bail!("refusing to remove non-socket path {}", path.display());
    }
    match UnixStream::connect(path) {
        Ok(_) => bail!("network helper socket {} is already active", path.display()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "cannot determine whether {} is a stale socket",
                    path.display()
                )
            });
        }
    }
    fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))
}

fn check_peer(stream: &UnixStream, allow_uid: u32, allow_pid: i32) -> Result<()> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot read peer credentials");
    }
    if cred.uid != 0 && (cred.uid != allow_uid || cred.pid != allow_pid) {
        bail!(
            "rejected network helper client uid={} pid={}",
            cred.uid,
            cred.pid
        );
    }
    Ok(())
}

fn handle_client(
    mut stream: UnixStream,
    allow_uid: u32,
    allow_pid: i32,
    state: &Arc<Mutex<AgentState>>,
) -> Result<()> {
    check_peer(&stream, allow_uid, allow_pid)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let request = read_http_request(&mut stream)?;
    let body: Value = if request.body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&request.body).context("invalid JSON request body")?
    };

    let (reply, fd, keepalive) = match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/ping") => (json!({"ok": true}), None, false),
        ("POST", "/tun-setup") => {
            let mut state = state.lock().unwrap();
            state.cleanup();
            let (fd, iface, gateway, config, log) = setup_tun(&body)?;
            state.tun = Some(TunState {
                iface,
                gateway,
                routes: Vec::new(),
                dns: None,
            });
            (json!({"config": config, "log_txt": log}), Some(fd), true)
        }
        ("POST", "/add-bypass-route") => (json!({}), None, false),
        ("POST", "/add-routes") => {
            let routes = string_array(&body, "routes")?;
            let mut state = state.lock().unwrap();
            let tun = state
                .tun
                .as_mut()
                .ok_or_else(|| anyhow!("TUN is not configured"))?;
            let outcome = linux_net::install_routes(&routes, &tun.iface, &tun.gateway)?;
            let installed = outcome.installed.clone();
            tun.routes.extend(installed);
            (
                json!({
                    "ok": true,
                    "installed": outcome.installed.len(),
                    "already_present": outcome.already_present,
                    "failed": outcome.failed,
                }),
                None,
                false,
            )
        }
        ("POST", "/set-dns") => {
            let servers = string_array(&body, "servers")?;
            let mut state = state.lock().unwrap();
            let tun = state
                .tun
                .as_mut()
                .ok_or_else(|| anyhow!("TUN is not configured"))?;
            if let Some(mut dns) = tun.dns.take() {
                dns.restore();
            }
            if !servers.is_empty() {
                let resolver_routes: Vec<String> = servers
                    .iter()
                    .map(|server| format!("{server}/32"))
                    .collect();
                let outcome =
                    linux_net::install_routes(&resolver_routes, &tun.iface, &tun.gateway)?;
                tun.routes.extend(outcome.installed);
                if !linux_net::resolvers_route_via_vpn(&tun.iface, &servers) {
                    bail!("pushed DNS server has no route through {}", tun.iface);
                }
                tun.dns = linux_net::DnsConfig::apply(&tun.iface, &servers)?;
            }
            (json!({"ok": true}), None, false)
        }
        ("POST", "/network-cleanup") => {
            let mut state = state.lock().unwrap();
            let tun = state
                .tun
                .as_mut()
                .ok_or_else(|| anyhow!("TUN is not configured"))?;
            tun.cleanup_network();
            (json!({"ok": true}), None, false)
        }
        ("GET", "/tun-destroy") => {
            state.lock().unwrap().cleanup();
            (json!({"log_txt": ""}), None, false)
        }
        ("POST", "/shutdown") => {
            state.lock().unwrap().cleanup();
            STOP.store(true, Ordering::Relaxed);
            (json!({"ok": true}), None, false)
        }
        _ => bail!("unknown helper request {} {}", request.method, request.path),
    };

    write_http_response(&mut stream, 200, "OK", &reply, keepalive)?;
    if let Some(fd) = fd {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        if byte[0] != b't' {
            bail!("client sent an invalid fd request");
        }
        send_fd(&stream, fd)?;
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest> {
    let mut headers = Vec::new();
    let mut window = [0u8; 4];
    while headers.len() < MAX_HEADER {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        headers.push(byte[0]);
        if headers.len() >= 4 {
            window.copy_from_slice(&headers[headers.len() - 4..]);
            if window == *b"\r\n\r\n" {
                break;
            }
        }
    }
    if !headers.ends_with(b"\r\n\r\n") {
        bail!("HTTP headers exceed {MAX_HEADER} bytes");
    }
    let text = std::str::from_utf8(&headers)?;
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| anyhow!("missing request line"))?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY {
        bail!("HTTP body exceeds {MAX_BODY} bytes");
    }
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body)?;
    Ok(HttpRequest { method, path, body })
}

fn write_http_response(
    stream: &mut UnixStream,
    status: u16,
    reason: &str,
    value: &Value,
    keepalive: bool,
) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: {}\r\n\r\n",
        body.len(),
        if keepalive { "keep-alive" } else { "close" }
    )?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn setup_tun(body: &Value) -> Result<(RawFd, String, String, Value, String)> {
    let tun = body
        .get("tun")
        .ok_or_else(|| anyhow!("tun-setup request has no tun object"))?;
    let config = body.get("config").cloned().unwrap_or_else(|| json!({}));
    if config.get("layer").and_then(Value::as_str).is_none() {
        bail!("tun-setup config.layer must be an OpenVPN Layer string");
    }
    let gateway = tun_gateway(tun);
    let tun_text = CString::new(serde_json::to_vec(tun)?)?;
    let config_text = CString::new(serde_json::to_vec(&config)?)?;
    let mut config_out = std::ptr::null_mut();
    let mut log_out = std::ptr::null_mut();
    let mut iface_out = std::ptr::null_mut();
    let mut error_out = std::ptr::null_mut();
    let fd = unsafe {
        ovpn_linux_tun_setup(
            tun_text.as_ptr(),
            config_text.as_ptr(),
            &mut config_out,
            &mut log_out,
            &mut iface_out,
            &mut error_out,
        )
    };
    let log = take_c_string(log_out);
    let error = take_c_string(error_out);
    if fd < 0 {
        bail!("TUN setup failed: {error}");
    }
    let iface = take_c_string(iface_out);
    let config_text = take_c_string(config_out);
    if iface.is_empty() {
        unsafe {
            libc::close(fd);
            let mut ignored = std::ptr::null_mut();
            ovpn_linux_tun_destroy(&mut ignored, &mut ignored);
        }
        bail!("TUN setup returned no interface name");
    }
    let config: Value =
        serde_json::from_str(&config_text).context("invalid config from TUN setup")?;
    Ok((fd, iface, gateway, config, log))
}

fn tun_gateway(tun: &Value) -> String {
    let addresses = tun
        .get("tunnel_addresses")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let index = tun
        .get("tunnel_address_index_ipv4")
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    index
        .try_into()
        .ok()
        .and_then(|index: usize| addresses.get(index))
        .and_then(|address| address.get("gateway"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn string_array(body: &Value, key: &str) -> Result<Vec<String>> {
    body.get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing array `{key}`"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("`{key}` contains a non-string value"))
        })
        .collect()
}

fn take_c_string(value: *mut c_char) -> String {
    if value.is_null() {
        return String::new();
    }
    let text = unsafe { CStr::from_ptr(value) }
        .to_string_lossy()
        .into_owned();
    unsafe { ovpn_string_free(value) };
    text
}

fn print_helper_message(what: &str, log: *mut c_char, error: *mut c_char, rc: i32) {
    let log = take_c_string(log);
    let error = take_c_string(error);
    if !log.trim().is_empty() {
        println!("[netcfg-agent] {what}: {}", log.trim());
    }
    if rc != 0 || !error.is_empty() {
        eprintln!("[netcfg-agent] {what} failed: {error}");
    }
}

fn send_fd(stream: &UnixStream, fd: RawFd) -> Result<()> {
    let mut byte = *b"T";
    let mut iovec = libc::iovec {
        iov_base: &mut byte as *mut _ as *mut c_void,
        iov_len: 1,
    };
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let words = space.div_ceil(std::mem::size_of::<usize>());
    let mut control = vec![0usize; words];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        if header.is_null() {
            bail!("cannot allocate SCM_RIGHTS header");
        }
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
        std::ptr::copy_nonoverlapping(&fd, libc::CMSG_DATA(header).cast::<RawFd>(), 1);
        if libc::sendmsg(stream.as_raw_fd(), &message, 0) < 0 {
            return Err(std::io::Error::last_os_error()).context("failed to send TUN fd");
        }
    }
    Ok(())
}

fn install_signal_handlers(watch_pid: i32) {
    unsafe extern "C" fn stop_handler(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    unsafe extern "C" fn forward_handler(signal: libc::c_int) {
        let pid = WATCHED_CLIENT_PID.load(Ordering::Relaxed);
        if pid > 1 {
            // kill(2) is async-signal-safe. The client owns session ordering:
            // stop OpenVPN, remove DNS/routes, release the TUN fd, then shut
            // down this helper over the authenticated control socket.
            unsafe {
                libc::kill(pid, signal);
            }
        }
    }
    unsafe {
        // The helper inherits the client's foreground terminal process group
        // so that sudo can prompt for a password normally. Ctrl-C therefore
        // reaches both processes (and in some sudo configurations only the
        // helper). The unprivileged client must be allowed to stop OpenVPN and
        // tear down its fd before the helper removes routes, DNS, and the
        // interface. A direct helper shutdown here races those writes, taking
        // the TUN down under the still-running data plane.
        //
        // When started with --watch-pid, forward terminal/termination signals
        // to that client so it always initiates the ordered cleanup.
        let signal_handler = if watch_pid > 1 {
            forward_handler as *const () as libc::sighandler_t
        } else {
            stop_handler as *const () as libc::sighandler_t
        };
        libc::signal(libc::SIGINT, signal_handler);
        libc::signal(libc::SIGTERM, signal_handler);
    }
}

fn watch_process(pid: i32) {
    if pid <= 1 {
        return;
    }
    while !STOP.load(Ordering::Relaxed) {
        let rc = unsafe { libc::kill(pid, 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                eprintln!("[netcfg-agent] client process {pid} exited; cleaning up");
                STOP.store(true, Ordering::Relaxed);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_helper_http_response() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: 11\r\n\r\n{\"ok\":true}";
        assert_eq!(parse_http_response(response).unwrap(), json!({"ok": true}));
    }

    #[test]
    fn extracts_ipv4_tunnel_gateway() {
        let tun = json!({
            "tunnel_address_index_ipv4": 0,
            "tunnel_addresses": [{
                "address": "172.18.82.116",
                "gateway": "172.18.80.1",
                "prefix_length": 20
            }]
        });
        assert_eq!(tun_gateway(&tun), "172.18.80.1");
    }

    #[test]
    fn reads_simple_http_request() {
        let mut request_bytes = std::io::Cursor::new(
            b"POST /add-routes HTTP/1.1\r\nContent-Type: application/json\r\n\
              Content-Length: 13\r\n\r\n{\"routes\":[]}",
        );
        let request = read_http_request(&mut request_bytes).unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/add-routes");
        assert_eq!(
            serde_json::from_slice::<Value>(&request.body).unwrap(),
            json!({"routes": []})
        );
    }

    #[test]
    fn rejects_integer_tun_builder_layer_schema() {
        let error = setup_tun(&json!({
            "tun": {},
            "config": {"layer": 3}
        }))
        .unwrap_err()
        .to_string();
        assert!(error.contains("config.layer"));
    }
}

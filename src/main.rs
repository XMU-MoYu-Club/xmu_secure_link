mod api;
mod config;
mod crypto;
mod ovpn3;
mod state;

#[cfg(not(target_os = "linux"))]
use std::collections::HashSet;

use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use xmu_secure_link::linux_agent;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConnectedInfo {
    tun_name: Option<String>,
    interface_index: Option<String>,
    gateway: String,
}

#[cfg(not(target_os = "linux"))]
struct InstalledRoutes {
    interface: String,
    gateway: String,
    cidrs: Vec<String>,
}

#[cfg(not(target_os = "linux"))]
impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        remove_app_routes(self);
    }
}

#[derive(Default)]
struct NetworkSession {
    #[cfg(not(target_os = "linux"))]
    routes: Option<InstalledRoutes>,
    #[cfg(target_os = "linux")]
    agent: Option<linux_agent::AgentProcess>,
}

impl NetworkSession {
    #[cfg(target_os = "linux")]
    fn start_privileged_helper(&mut self) -> Result<()> {
        self.agent = Some(linux_agent::AgentProcess::start()?);
        Ok(())
    }

    fn cleanup(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(mut agent) = self.agent.take() {
            agent.shutdown();
        }
        #[cfg(not(target_os = "linux"))]
        {
            // Dropping the route set removes only routes that this process added.
            self.routes.take();
        }
    }

    fn cleanup_network(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(agent) = self.agent.as_ref() {
            match agent.cleanup_network() {
                Ok(()) => {}
                Err(err) => {
                    eprintln!("[netcfg] failed to clean up Linux network state: {err:#}")
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.routes.take();
        }
    }
}

impl Drop for NetworkSession {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    println!("=======================================================");
    println!("  XMU SecureLink VPN");
    let platform = ovpn3::platform();
    if !platform.is_empty() {
        println!("  {platform}");
    }
    println!("=======================================================");

    // Register before launching the privileged helper. Some sudo/terminal
    // combinations deliver Ctrl-C only to the helper; the helper forwards it
    // to this PID, which must already have a graceful signal handler.
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    warn_if_not_privileged();
    #[cfg(target_os = "linux")]
    {
        xmu_secure_link::linux_net::preflight();
        linux_agent::recover_stale_dns_if_needed()?;
    }

    let data_dir = state::data_dir()?;
    let mut api = api::SecureLinkApi::new(&data_dir)?;

    // Session refresh, or interactive SSO (browser + pasted callback URL).
    api.login(None).await?;

    let vpn_config = api.get_vpn_config().await?;
    if api::return_code(&vpn_config) != 1 {
        return Err(anyhow!(
            "get_vpn_config failed: {}",
            vpn_config.get("returnMsg").unwrap_or(&vpn_config)
        ));
    }

    let generated = config::generate(&mut api, &vpn_config)?;
    println!(
        "Remotes: {}",
        generated
            .remotes
            .iter()
            .map(|(h, p)| format!("{h}:{p}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let (vpn, mut rx) = ovpn3::Vpn::new()?;
    vpn.prepare(
        &generated.profile,
        &generated.username,
        &generated.password,
        &generated.peer_info,
    )?;

    let mut network = NetworkSession::default();
    #[cfg(target_os = "linux")]
    network.start_privileged_helper()?;

    // connect() blocks until the session ends; run it off the async runtime.
    let handle = vpn.handle();
    let mut connect = tokio::task::spawn_blocking(move || ovpn3::run_connect(handle));

    println!("Connecting... (press Ctrl-C to disconnect)");
    let mut stopping = false;
    // SecureLink pushes its split-tunnel ACL as `app` options (which OpenVPN3
    // ignores), not as routes. Collect those destinations from the log stream
    // and install host routes for them once the interface is up.
    let mut app_routes: Vec<String> = Vec::new();
    let mut dns_servers: Vec<String> = Vec::new();
    let outcome = loop {
        tokio::select! {
            // The blocking connect() finished (clean exit or error) — report it.
            res = &mut connect => break res,
            msg = rx.recv() => match msg {
                Some(ovpn3::Msg::Log(line)) => {
                    for physical in line.split('\n') {
                        if let Some(cidr) = parse_app_route(physical) {
                            app_routes.push(cidr);
                        }
                        if let Some(server) = parse_dns_server(physical) {
                            dns_servers.push(server);
                        }
                    }
                    println!("[ovpn] {line}");
                }
                Some(ovpn3::Msg::Event(ev)) => {
                    if ev.info.is_empty() {
                        println!("[event] {}", ev.name);
                    } else {
                        println!("[event] {} {}", ev.name, ev.info);
                    }
                    match ev.name.as_str() {
                        "CONNECTED" => {
                            println!(">> VPN connected");
                            match parse_connected_info(&ev.info) {
                                Some(connected) => {
                                    configure_network(
                                        &mut network,
                                        &connected,
                                        &app_routes,
                                        &dns_servers,
                                    );
                                }
                                None => println!(
                                    "[route] could not parse interface/gateway from CONNECTED \
                                     info; split-tunnel routes not installed"
                                ),
                            }
                            // In debug builds, prove the tunnel actually routes
                            // traffic by reaching intranet-only hosts unreachable
                            // off-VPN. Disabled in release.
                            #[cfg(debug_assertions)]
                            {
                                tokio::spawn(probe_ftp());
                                tokio::spawn(probe_ssh());
                            }
                        }
                        _ if ev.fatal => {
                            eprintln!(">> fatal: {} {}", ev.name, ev.info);
                            vpn.stop();
                            stopping = true;
                        }
                        _ => {}
                    }
                }
                // Channel only closes when the client is dropped; ignore until
                // the connect task itself completes.
                None => {}
            },
            _ = async {
                #[cfg(unix)]
                {
                    sigint.recv().await;
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }, if !stopping => {
                println!("\nDisconnecting...");
                vpn.stop();
                stopping = true;
            }
            _ = async {
                #[cfg(unix)]
                {
                    sigterm.recv().await;
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            }, if !stopping => {
                println!("\nReceived termination signal, disconnecting...");
                vpn.stop();
                stopping = true;
            }
        }
    };

    // Drain any log/event lines the worker emitted just before exiting.
    while let Ok(msg) = rx.try_recv() {
        match msg {
            ovpn3::Msg::Log(line) => println!("[ovpn] {line}"),
            ovpn3::Msg::Event(ev) => println!("[event] {} {}", ev.name, ev.info),
        }
    }

    // connect() has returned, so the OpenVPN worker has stopped writing.
    // Restore DNS and remove routes while the TUN interface still exists, then
    // release the client's last TUN fd, and finally stop the root helper.
    network.cleanup_network();
    drop(vpn);
    network.cleanup();

    match outcome {
        Ok(Ok(())) => println!("VPN disconnected"),
        Ok(Err(err)) => return Err(err),
        Err(join_err) => return Err(anyhow!("connect task panicked: {join_err}")),
    }
    Ok(())
}

/// Extract the destination CIDR from a SecureLink `app` ACL log line, e.g.
/// `129 [app] [[addr:121.192.180.236/32][proto:any] [port:21]]` -> `121.192.180.236/32`.
fn parse_app_route(line: &str) -> Option<String> {
    if !line.contains("[app]") {
        return None;
    }
    let after = line.split("[addr:").nth(1)?;
    let cidr = after.split(']').next()?.trim();
    let (ip, _prefix) = cidr.split_once('/')?;
    if ip.split('.').count() == 4 && ip.split('.').all(|o| o.parse::<u8>().is_ok()) {
        Some(cidr.to_string())
    } else {
        None
    }
}

/// Extract pushed DNS servers from OpenVPN's `dhcp-option` log lines.
fn parse_dns_server(line: &str) -> Option<String> {
    if !line.contains("[dhcp-option]") || !line.contains("[DNS]") {
        return None;
    }
    let after = line.split("[DNS]").nth(1)?.trim_start();
    let server = after.strip_prefix('[')?.split(']').next()?.trim();
    is_ipv4(server).then(|| server.to_string())
}

/// Pull the VPN interface name/index and gateway out of CONNECTED event info.
///
/// Windows supplies `vpn_interface_index=11`; Linux names the TUN interface in
/// the common `on tun0/<address>` portion and does not set the Windows adapter
/// index.
fn parse_connected_info(info: &str) -> Option<ConnectedInfo> {
    let tun_name = info
        .split(" on ")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    let interface_index = info
        .split("vpn_interface_index=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::trim)
        .filter(|index| !index.is_empty())
        .map(str::to_string);
    let gateway = info
        .split("gw=[")
        .nth(1)?
        .split(['/', ']'])
        .next()?
        .trim()
        .to_string();
    if gateway.is_empty() || (tun_name.is_none() && interface_index.is_none()) {
        return None;
    }
    Some(ConnectedInfo {
        tun_name,
        interface_index,
        gateway,
    })
}

#[cfg(target_os = "linux")]
fn configure_network(
    network: &mut NetworkSession,
    connected: &ConnectedInfo,
    app_routes: &[String],
    dns_servers: &[String],
) {
    let Some(agent) = network.agent.as_ref() else {
        eprintln!("[netcfg] privileged network helper is not running");
        return;
    };
    if connected.tun_name.is_none() {
        eprintln!("[route] CONNECTED info did not contain a Linux TUN interface name");
    }
    if let Err(err) = agent.add_routes(app_routes) {
        eprintln!("[route] failed to install Linux split-tunnel routes: {err:#}");
    }
    if let Err(err) = agent.set_dns(dns_servers) {
        eprintln!("[dns] failed to configure resolver: {err:#}");
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_network(
    network: &mut NetworkSession,
    connected: &ConnectedInfo,
    app_routes: &[String],
    _dns_servers: &[String],
) {
    network.routes = install_app_routes(app_routes, connected);
}

#[cfg(not(target_os = "linux"))]
fn unique_cidrs(routes: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    routes
        .iter()
        .filter(|c| seen.insert((*c).clone()))
        .cloned()
        .collect()
}

/// Install host routes for the SecureLink split-tunnel destinations through the
/// VPN interface so matching traffic is forwarded into the tunnel.
#[cfg(target_os = "windows")]
fn install_app_routes(routes: &[String], connected: &ConnectedInfo) -> Option<InstalledRoutes> {
    let unique = unique_cidrs(routes);
    let if_index = connected.interface_index.as_deref()?;
    println!(
        "[route] installing {} split-tunnel route(s) via interface {if_index} (nexthop {gateway})",
        unique.len(),
        gateway = connected.gateway
    );

    let (mut added, mut existed, mut failed) = (0usize, 0usize, 0usize);
    let mut installed = Vec::new();
    for cidr in &unique {
        let out = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "add",
                "route",
                &format!("prefix={cidr}"),
                &format!("interface={if_index}"),
                &format!("nexthop={}", connected.gateway),
                "store=active",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                added += 1;
                installed.push(cidr.clone());
                println!("[route]   + {cidr} -> if{if_index}");
            }
            Ok(o) => {
                let detail = netsh_message(&o);
                // netsh returns failure when the route already exists; treat
                // that as benign and surface anything else.
                if detail.contains("already exists") || detail.contains("已经存在") {
                    existed += 1;
                    println!("[route]   = {cidr} (already present)");
                } else {
                    failed += 1;
                    eprintln!("[route]   ! {cidr}: {detail}");
                }
            }
            Err(e) => {
                failed += 1;
                eprintln!("[route]   ! {cidr}: failed to run netsh: {e}");
            }
        }
    }

    println!(
        "[route] done: {added} added, {existed} already present, {failed} failed (of {} total)",
        unique.len()
    );
    Some(InstalledRoutes {
        interface: if_index.to_string(),
        gateway: connected.gateway.clone(),
        cidrs: installed,
    })
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn install_app_routes(routes: &[String], _connected: &ConnectedInfo) -> Option<InstalledRoutes> {
    let _ = routes;
    None
}

/// Remove the split-tunnel routes installed by [`install_app_routes`].
#[cfg(not(target_os = "linux"))]
fn remove_app_routes(routes: &InstalledRoutes) {
    if routes.cidrs.is_empty() {
        return;
    }
    println!(
        "[route] removing {} split-tunnel route(s) on exit...",
        routes.cidrs.len()
    );
    let removed = remove_routes_platform(routes);
    println!("[route] removed {removed}/{} route(s)", routes.cidrs.len());
}

#[cfg(target_os = "windows")]
fn remove_routes_platform(routes: &InstalledRoutes) -> usize {
    let mut removed = 0usize;
    for cidr in &routes.cidrs {
        let ok = std::process::Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "delete",
                "route",
                &format!("prefix={cidr}"),
                &format!("interface={}", routes.interface),
                "store=active",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            removed += 1;
        }
    }
    removed
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn remove_routes_platform(_routes: &InstalledRoutes) -> usize {
    0
}

/// Combine netsh stdout/stderr into a single trimmed message for diagnostics.
#[cfg(target_os = "windows")]
fn netsh_message(out: &std::process::Output) -> String {
    let mut msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if msg.is_empty() {
        msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    }
    if msg.is_empty() {
        msg = format!("netsh exited with {}", out.status);
    }
    msg
}

/// Connect to an intranet-only FTP host and attempt a login. Reachable only if
/// VPN traffic is actually routed through the tunnel (the host is not exposed to
/// the public internet), so this is a real end-to-end routing check.
#[cfg(debug_assertions)]
async fn probe_ftp() {
    const ADDR: &str = "121.192.180.236:21";
    println!("[ftp-probe] testing intranet FTP {ADDR} through the tunnel...");
    match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        ftp_login_probe(ADDR, "student", "ILoveSoftware!"),
    )
    .await
    {
        Ok(Ok(message)) => println!(">> FTP probe SUCCESS (tunnel routes traffic): {message}"),
        Ok(Err(err)) => println!(">> FTP probe FAILED: {err}"),
        Err(_) => println!(
            ">> FTP probe FAILED: timeout (tunnel up but traffic not routed — \
             run elevated so routes install)"
        ),
    }
}

/// Connect to an intranet-only SSH host and read its banner. Like the FTP
/// probe, this only succeeds if traffic is routed through the tunnel.
#[cfg(debug_assertions)]
async fn probe_ssh() {
    const ADDR: &str = "59.77.5.59:2222";
    println!("[ssh-probe] testing intranet SSH {ADDR} through the tunnel...");
    match tokio::time::timeout(std::time::Duration::from_secs(15), ssh_banner_probe(ADDR)).await {
        Ok(Ok(banner)) => println!(">> SSH probe SUCCESS (tunnel routes traffic): {banner}"),
        Ok(Err(err)) => println!(">> SSH probe FAILED: {err}"),
        Err(_) => println!(">> SSH probe FAILED: timeout (host not routed through tunnel)"),
    }
}

#[cfg(debug_assertions)]
async fn ssh_banner_probe(addr: &str) -> Result<String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpStream;

    let mut reader = BufReader::new(TcpStream::connect(addr).await?);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let line = line.trim().to_string();
    if !line.starts_with("SSH-") {
        return Err(anyhow!("unexpected SSH banner: {line}"));
    }
    Ok(line)
}

#[cfg(debug_assertions)]
async fn ftp_login_probe(addr: &str, username: &str, password: &str) -> Result<String> {
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let mut reader = BufReader::new(TcpStream::connect(addr).await?);
    let greeting = read_ftp_response(&mut reader).await?;
    if !greeting.starts_with("220") {
        return Err(anyhow!("unexpected FTP greeting: {greeting}"));
    }

    reader
        .get_mut()
        .write_all(format!("USER {username}\r\n").as_bytes())
        .await?;
    let user_resp = read_ftp_response(&mut reader).await?;
    if !(user_resp.starts_with("331") || user_resp.starts_with("230")) {
        return Err(anyhow!("USER rejected: {user_resp}"));
    }

    if user_resp.starts_with("331") {
        reader
            .get_mut()
            .write_all(format!("PASS {password}\r\n").as_bytes())
            .await?;
        let pass_resp = read_ftp_response(&mut reader).await?;
        if !pass_resp.starts_with("230") {
            return Err(anyhow!("PASS rejected: {pass_resp}"));
        }
        return Ok(pass_resp);
    }

    Ok(user_resp)
}

#[cfg(debug_assertions)]
async fn read_ftp_response<R>(reader: &mut tokio::io::BufReader<R>) -> Result<String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;

    let mut line = String::new();
    reader.read_line(&mut line).await?;
    if line.len() < 4 {
        return Ok(line.trim().to_string());
    }
    let code = line[..3].to_string();
    let mut last = line.trim().to_string();
    if line.as_bytes().get(3) == Some(&b'-') {
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                break;
            }
            last = line.trim().to_string();
            if line.starts_with(&code) && line.as_bytes().get(3) == Some(&b' ') {
                break;
            }
        }
    }
    Ok(last)
}

/// OpenVPN3 configures the OS tun adapter and routes directly in-process, which
/// needs elevated privileges. Warn early instead of failing deep in connect().
fn warn_if_not_privileged() {
    #[cfg(target_os = "windows")]
    {
        if !is_elevated_windows() {
            println!(
                "[warn] Not running as Administrator. The VPN tunnel needs elevation; \
                 re-run from an elevated terminal if connect fails."
            );
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // SAFETY: getuid is always safe to call.
        let uid = unsafe { libc_getuid() };
        if uid != 0 {
            println!("[warn] Not running as root. The VPN tunnel needs root privileges.");
        }
    }
}

#[cfg(target_os = "windows")]
fn is_elevated_windows() -> bool {
    // Best-effort: a writable handle to the physical drive only succeeds elevated.
    // Avoid extra crates by probing a privileged path via std.
    std::fs::OpenOptions::new()
        .write(true)
        .open(r"\\.\PHYSICALDRIVE0")
        .is_ok()
}

#[cfg(all(unix, not(target_os = "linux")))]
unsafe extern "C" {
    #[link_name = "getuid"]
    fn libc_getuid() -> u32;
}

fn is_ipv4(value: &str) -> bool {
    value.split('.').count() == 4 && value.split('.').all(|octet| octet.parse::<u8>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_connected_info_without_adapter_index() {
        let info = "user@219.229.81.217:10000 (219.229.81.217) via TCPv4 \
                    on tun0/172.18.82.116/ gw=[172.18.80.1/] mtu=1500";
        assert_eq!(
            parse_connected_info(info),
            Some(ConnectedInfo {
                tun_name: Some("tun0".to_string()),
                interface_index: None,
                gateway: "172.18.80.1".to_string(),
            })
        );
    }

    #[test]
    fn parses_windows_connected_info_with_adapter_index() {
        let info = "user@219.229.81.217:10000 via TCPv4 on ovpn-dco-win/172.18.82.116/ \
                    gw=[172.18.80.1/] mtu=1500 vpn_interface_index=11";
        let parsed = parse_connected_info(info).unwrap();
        assert_eq!(parsed.tun_name.as_deref(), Some("ovpn-dco-win"));
        assert_eq!(parsed.interface_index.as_deref(), Some("11"));
        assert_eq!(parsed.gateway, "172.18.80.1");
    }

    #[test]
    fn parses_pushed_dns_server() {
        let line = "129 [dhcp-option] [DNS] [210.34.0.18]";
        assert_eq!(parse_dns_server(line).as_deref(), Some("210.34.0.18"));
    }

    #[test]
    fn ignores_invalid_or_unrelated_dhcp_options() {
        assert!(parse_dns_server("129 [dhcp-option] [DNS] [not-an-ip]").is_none());
        assert!(parse_dns_server("129 [dhcp-option] [DOMAIN] [xmu.edu.cn]").is_none());
        assert!(parse_dns_server("129 [app] [[addr:121.192.180.236/32]]").is_none());
    }

    #[test]
    fn parses_app_acl_route() {
        let line = "129 [app] [[addr:121.192.180.236/32][proto:any] [port:21]]";
        assert_eq!(parse_app_route(line).as_deref(), Some("121.192.180.236/32"));
    }
}

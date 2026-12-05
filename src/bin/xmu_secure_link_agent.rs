#[cfg(target_os = "linux")]
use anyhow::{Result, bail};
#[cfg(target_os = "linux")]
use xmu_secure_link::linux_agent;

#[cfg(target_os = "linux")]
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--recover-dns") {
        if unsafe { libc::geteuid() } != 0 {
            bail!("--recover-dns requires root");
        }
        xmu_secure_link::linux_net::recover_stale_resolv_config();
        return Ok(());
    }

    let mut allow_uid = None;
    let mut watch_pid = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-uid" => {
                allow_uid = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--allow-uid requires a value"))?
                        .parse::<u32>()?,
                );
            }
            "--watch-pid" => {
                watch_pid = Some(
                    args.next()
                        .ok_or_else(|| anyhow::anyhow!("--watch-pid requires a value"))?
                        .parse::<i32>()?,
                );
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    let uid = allow_uid.ok_or_else(|| anyhow::anyhow!("--allow-uid is required"))?;
    let pid = watch_pid.ok_or_else(|| anyhow::anyhow!("--watch-pid is required"))?;
    linux_agent::run_helper(uid, pid)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("xmu_secure_link_agent is only used on Linux");
    std::process::exit(1);
}

mod cli;
mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

use anyhow::bail;
use clap::Parser;
use cli::CliArgs;

fn main() -> anyhow::Result<()> {
    env_logger::init();
    let args = CliArgs::parse();

    log::info!("Logster Integrator starting...");

    // Check for elevated privileges
    common::check_privileges()?;

    // Validate platform-specific arguments
    validate_args(&args)?;

    // Dispatch to platform-specific setup
    #[cfg(target_os = "windows")]
    windows::run_windows_setup(&args)?;

    #[cfg(target_os = "linux")]
    linux::run_linux_setup(&args)?;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    bail!("Unsupported operating system. Only Windows and Linux are supported.");

    #[cfg(any(target_os = "windows", target_os = "linux"))]
    {
        log::info!("Logster Integrator setup completed successfully.");
        Ok(())
    }
}

fn validate_args(args: &CliArgs) -> anyhow::Result<()> {
    let bin_dir = common::get_bin_dir()?;

    // Validate Windows-specific args
    #[cfg(target_os = "windows")]
    {
        let sysmon_config = args
            .sysmon_config
            .clone()
            .unwrap_or_else(|| bin_dir.join("sysmon-config.xml"));
        if !sysmon_config.exists() {
            bail!(
                "Sysmon config file not found: {}. Provide --sysmon-config or place sysmon-config.xml next to the binary.",
                sysmon_config.display()
            );
        }

        let winlogbeat_config = args
            .winlogbeat_config
            .clone()
            .unwrap_or_else(|| bin_dir.join("winlogbeat.yml"));
        if !winlogbeat_config.exists() {
            bail!(
                "Winlogbeat config file not found: {}. Provide --winlogbeat-config or place winlogbeat.yml next to the binary.",
                winlogbeat_config.display()
            );
        }

        if let Some(ref path) = args.sysmon_path {
            if !path.exists() {
                bail!("Sysmon installer not found: {}", path.display());
            }
        }
        if let Some(ref path) = args.winlogbeat_path {
            if !path.exists() {
                bail!("Winlogbeat archive not found: {}", path.display());
            }
        }
    }

    // Validate Linux-specific args
    #[cfg(target_os = "linux")]
    {
        let auditd_rules = args
            .auditd_rules
            .clone()
            .unwrap_or_else(|| bin_dir.join("audit.rules"));
        if !auditd_rules.exists() {
            bail!(
                "Auditd rules file not found: {}. Provide --auditd-rules or place audit.rules next to the binary.",
                auditd_rules.display()
            );
        }

        let rsyslog_config = args
            .rsyslog_config
            .clone()
            .unwrap_or_else(|| bin_dir.join("rsyslog-logster.conf"));
        if !rsyslog_config.exists() {
            bail!(
                "Rsyslog config file not found: {}. Provide --rsyslog-config or place rsyslog-logster.conf next to the binary.",
                rsyslog_config.display()
            );
        }
    }

    // Suppress unused variable warning on unsupported platforms
    let _ = &bin_dir;

    Ok(())
}

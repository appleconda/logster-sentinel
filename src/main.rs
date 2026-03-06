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

    log::info!("Logster Sentinel starting...");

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
        log::info!("Logster Sentinel setup completed successfully.");
        Ok(())
    }
}

fn validate_args(args: &CliArgs) -> anyhow::Result<()> {
    // Validate Windows-specific args
    #[cfg(target_os = "windows")]
    {
        if args.sysmon_config.is_none() {
            bail!("--sysmon-config is required on Windows");
        }
        let sysmon_config = args.sysmon_config.as_ref().unwrap();
        if !sysmon_config.exists() {
            bail!(
                "Sysmon config file not found: {}",
                sysmon_config.display()
            );
        }

        let winlogbeat_config = args
            .winlogbeat_config
            .as_deref()
            .unwrap_or(std::path::Path::new("winlogbeat.yml"));
        if !winlogbeat_config.exists() {
            bail!(
                "Winlogbeat config file not found: {}. Provide --winlogbeat-config or place winlogbeat.yml in the current directory.",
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
            .as_deref()
            .unwrap_or(std::path::Path::new("audit.rules"));
        if !auditd_rules.exists() {
            bail!(
                "Auditd rules file not found: {}. Provide --auditd-rules or place audit.rules in the current directory.",
                auditd_rules.display()
            );
        }

        let rsyslog_config = args
            .rsyslog_config
            .as_deref()
            .unwrap_or(std::path::Path::new("rsyslog-logster.conf"));
        if !rsyslog_config.exists() {
            bail!(
                "Rsyslog config file not found: {}. Provide --rsyslog-config or place rsyslog-logster.conf in the current directory.",
                rsyslog_config.display()
            );
        }
    }

    Ok(())
}

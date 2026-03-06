use crate::cli::CliArgs;
use crate::common;
use anyhow::Context;
use std::path::PathBuf;

pub fn run_linux_setup(args: &CliArgs) -> anyhow::Result<()> {
    log::info!("Starting Linux endpoint setup...");

    setup_auditd(args)?;
    setup_rsyslog(args)?;

    log::info!("Linux endpoint setup completed successfully.");
    Ok(())
}

fn setup_auditd(args: &CliArgs) -> anyhow::Result<()> {
    log::info!("=== Setting up auditd ===");

    // Install auditd if not present
    install_package_if_missing("auditd", &["auditd", "audit"])?;

    // Resolve auditd rules file - defaults to audit.rules next to binary
    let bin_dir = common::get_bin_dir()?;
    let default_rules = bin_dir.join("audit.rules");
    let rules_src = args.auditd_rules.as_deref().unwrap_or(&default_rules);

    // Copy rules to /etc/audit/rules.d/
    let rules_dest = std::path::Path::new("/etc/audit/rules.d/logster.rules");
    common::copy_file(rules_src, rules_dest)
        .context("Failed to copy auditd rules")?;

    // Restart auditd to apply rules
    common::run_command("systemctl", &["restart", "auditd"])
        .context("Failed to restart auditd")?;

    log::info!("auditd configured and restarted successfully.");
    Ok(())
}

fn setup_rsyslog(args: &CliArgs) -> anyhow::Result<()> {
    log::info!("=== Setting up rsyslog ===");

    // Install rsyslog if not present
    install_package_if_missing("rsyslogd", &["rsyslog", "rsyslog"])?;

    // Install rsyslog-kafka module
    install_package_if_missing_silent(&["rsyslog-kafka", "rsyslog-kafka"])?;

    // Resolve rsyslog config - defaults to rsyslog-logster.conf next to binary
    let bin_dir = common::get_bin_dir()?;
    let default_config = bin_dir.join("rsyslog-logster.conf");
    let config_src = args.rsyslog_config.as_deref().unwrap_or(&default_config);

    // Copy config with broker address replacement
    let config_dest = std::path::Path::new("/etc/rsyslog.d/logster.conf");
    common::copy_config_with_broker_replace(config_src, config_dest, &args.kafka_brokers)
        .context("Failed to copy rsyslog config")?;

    // Restart rsyslog to apply config
    common::run_command("systemctl", &["restart", "rsyslog"])
        .context("Failed to restart rsyslog")?;

    log::info!("rsyslog configured and restarted successfully.");
    Ok(())
}

/// Detect the package manager available on the system.
fn detect_package_manager() -> anyhow::Result<PackageManager> {
    if which_exists("apt-get") {
        Ok(PackageManager::Apt)
    } else if which_exists("yum") {
        Ok(PackageManager::Yum)
    } else if which_exists("dnf") {
        Ok(PackageManager::Dnf)
    } else {
        anyhow::bail!("No supported package manager found (apt-get, yum, or dnf required)");
    }
}

enum PackageManager {
    Apt,
    Yum,
    Dnf,
}

fn which_exists(cmd: &str) -> bool {
    std::process::Command::new("which")
        .arg(cmd)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Install a package if the given binary is not found on the system.
/// `package_names` is [apt_name, yum/dnf_name].
fn install_package_if_missing(binary: &str, package_names: &[&str; 2]) -> anyhow::Result<()> {
    if which_exists(binary) {
        log::info!("{} is already installed.", binary);
        return Ok(());
    }

    let pm = detect_package_manager()?;
    let (cmd, pkg) = match pm {
        PackageManager::Apt => ("apt-get", package_names[0]),
        PackageManager::Yum => ("yum", package_names[1]),
        PackageManager::Dnf => ("dnf", package_names[1]),
    };

    log::info!("Installing {} via {}...", pkg, cmd);
    common::run_command(cmd, &["install", "-y", pkg])
        .with_context(|| format!("Failed to install {}", pkg))?;

    Ok(())
}

/// Install a package without checking for a binary first (for library/module packages).
/// `package_names` is [apt_name, yum/dnf_name].
fn install_package_if_missing_silent(package_names: &[&str; 2]) -> anyhow::Result<()> {
    let pm = detect_package_manager()?;
    let (cmd, pkg) = match pm {
        PackageManager::Apt => ("apt-get", package_names[0]),
        PackageManager::Yum => ("yum", package_names[1]),
        PackageManager::Dnf => ("dnf", package_names[1]),
    };

    log::info!("Ensuring {} is installed via {}...", pkg, cmd);
    // This may succeed even if already installed
    common::run_command(cmd, &["install", "-y", pkg])
        .with_context(|| format!("Failed to install {}", pkg))?;

    Ok(())
}

use crate::cli::CliArgs;
use crate::common;
use anyhow::Context;
use std::path::PathBuf;

const SYSMON_URL: &str = "https://live.sysinternals.com/Sysmon64.exe";
const WINLOGBEAT_URL: &str = "https://artifacts.elastic.co/downloads/beats/winlogbeat/winlogbeat-8.17.0-windows-x86_64.zip";
const WINLOGBEAT_INSTALL_DIR: &str = r"C:\Program Files\winlogbeat";

pub fn run_windows_setup(args: &CliArgs) -> anyhow::Result<()> {
    let work_dir = common::get_work_dir()?;

    log::info!("Starting Windows endpoint setup...");

    setup_sysmon(args, &work_dir)?;
    setup_winlogbeat(args, &work_dir)?;

    log::info!("Windows endpoint setup completed successfully.");
    Ok(())
}

/// Check if Sysmon is already installed by querying its service.
fn is_sysmon_installed() -> bool {
    common::run_command_quiet("sc", &["query", "Sysmon64"])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Check if a Windows service exists.
fn is_service_installed(name: &str) -> bool {
    common::run_command_quiet("sc", &["query", name])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Check if a Windows service is running.
fn is_service_running(name: &str) -> bool {
    common::run_command_quiet("sc", &["query", name])
        .map(|o| {
            let stdout = String::from_utf8_lossy(&o.stdout);
            o.status.success() && stdout.contains("RUNNING")
        })
        .unwrap_or(false)
}

fn setup_sysmon(args: &CliArgs, work_dir: &PathBuf) -> anyhow::Result<()> {
    log::info!("=== Setting up Sysmon ===");

    // Resolve Sysmon binary
    let sysmon_exe = common::resolve_artifact(
        args.sysmon_path.as_deref(),
        SYSMON_URL,
        work_dir,
        "Sysmon64.exe",
    )
    .context("Failed to resolve Sysmon binary")?;

    // Resolve sysmon config - defaults to sysmon-config.xml next to binary
    let bin_dir = common::get_bin_dir()?;
    let default_sysmon_config = bin_dir.join("sysmon-config.xml");
    let sysmon_config = args
        .sysmon_config
        .as_deref()
        .unwrap_or(&default_sysmon_config);

    // Copy sysmon config to working directory
    let config_dest = work_dir.join("sysmon-config.xml");
    common::copy_file(sysmon_config, &config_dest)
        .context("Failed to copy sysmon config")?;

    let sysmon_path_str = sysmon_exe.to_string_lossy();
    let config_path_str = config_dest.to_string_lossy();

    if is_sysmon_installed() {
        // Sysmon already installed — update the config
        log::info!("Sysmon is already installed. Updating configuration...");
        common::run_command(
            &sysmon_path_str,
            &["-c", &config_path_str],
        )
        .context("Failed to update Sysmon configuration")?;
        log::info!("Sysmon configuration updated successfully.");
    } else {
        // Fresh install
        common::run_command(
            &sysmon_path_str,
            &["-accepteula", "-i", &config_path_str],
        )
        .context("Failed to install Sysmon")?;
        log::info!("Sysmon installed successfully.");
    }

    Ok(())
}

fn setup_winlogbeat(args: &CliArgs, work_dir: &PathBuf) -> anyhow::Result<()> {
    log::info!("=== Setting up Winlogbeat ===");

    // Resolve Winlogbeat archive
    let winlogbeat_archive = common::resolve_artifact(
        args.winlogbeat_path.as_deref(),
        WINLOGBEAT_URL,
        work_dir,
        "winlogbeat.zip",
    )
    .context("Failed to resolve Winlogbeat archive")?;

    // Create install directory
    std::fs::create_dir_all(WINLOGBEAT_INSTALL_DIR)
        .with_context(|| format!("Failed to create directory {}", WINLOGBEAT_INSTALL_DIR))?;

    // Extract the zip using PowerShell
    let archive_str = winlogbeat_archive.to_string_lossy();
    common::run_command(
        "powershell",
        &[
            "-Command",
            &format!(
                "Expand-Archive -Path '{}' -DestinationPath '{}' -Force",
                archive_str, WINLOGBEAT_INSTALL_DIR
            ),
        ],
    )
    .context("Failed to extract Winlogbeat archive")?;

    // Resolve winlogbeat config - defaults to winlogbeat.yml next to binary
    let bin_dir = common::get_bin_dir()?;
    let default_config = bin_dir.join("winlogbeat.yml");
    let winlogbeat_config = args.winlogbeat_config.as_deref().unwrap_or(&default_config);

    // Copy winlogbeat.yml with broker replacement
    let config_dest = find_winlogbeat_dir()?.join("winlogbeat.yml");
    common::copy_config_with_broker_replace(winlogbeat_config, &config_dest, &args.kafka_brokers)
        .context("Failed to copy winlogbeat config")?;

    let winlogbeat_exe = find_winlogbeat_dir()?.join("winlogbeat.exe");
    let exe_str = winlogbeat_exe.to_string_lossy();

    if is_service_installed("winlogbeat") {
        // Service already exists — stop it, then restart with new config
        log::info!("Winlogbeat service already exists. Restarting with updated config...");
        if is_service_running("winlogbeat") {
            common::run_command("sc", &["stop", "winlogbeat"])
                .context("Failed to stop Winlogbeat service")?;
        }
        common::run_command("sc", &["start", "winlogbeat"])
            .context("Failed to start Winlogbeat service")?;
    } else {
        // Fresh install
        common::run_command(&exe_str, &["install"])
            .context("Failed to install Winlogbeat service")?;
        common::run_command("sc", &["start", "winlogbeat"])
            .context("Failed to start Winlogbeat service")?;
    }

    log::info!("Winlogbeat installed and started successfully.");
    Ok(())
}

/// Find the extracted winlogbeat directory inside the install dir.
/// The zip typically extracts to a subdirectory like `winlogbeat-8.17.0-windows-x86_64/`.
fn find_winlogbeat_dir() -> anyhow::Result<PathBuf> {
    let install_dir = std::path::Path::new(WINLOGBEAT_INSTALL_DIR);
    for entry in std::fs::read_dir(install_dir)
        .with_context(|| format!("Failed to read {}", WINLOGBEAT_INSTALL_DIR))?
    {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("winlogbeat") {
                return Ok(entry.path());
            }
        }
    }
    // Fallback: use the install dir itself
    Ok(install_dir.to_path_buf())
}

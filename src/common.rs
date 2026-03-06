use anyhow::{bail, Context};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Check if the current process is running with elevated privileges.
pub fn check_privileges() -> anyhow::Result<()> {
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("net")
            .args(["session"])
            .output()
            .context("Failed to check admin privileges")?;
        if !output.status.success() {
            bail!("This tool must be run as Administrator. Please re-run with elevated privileges.");
        }
    }

    #[cfg(target_os = "linux")]
    {
        let output = Command::new("id")
            .args(["-u"])
            .output()
            .context("Failed to check root privileges")?;
        let uid = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if uid != "0" {
            bail!("This tool must be run as root. Please re-run with sudo or as root.");
        }
    }

    Ok(())
}

/// Download a file from `url` and save it to `dest`.
pub fn download_file(url: &str, dest: &Path) -> anyhow::Result<()> {
    log::info!("Downloading {} -> {}", url, dest.display());

    let response = reqwest::blocking::get(url)
        .with_context(|| format!("Failed to download from {}", url))?;

    if !response.status().is_success() {
        bail!(
            "Download failed with HTTP {}: {}",
            response.status(),
            url
        );
    }

    let bytes = response
        .bytes()
        .with_context(|| format!("Failed to read response body from {}", url))?;

    let mut file = std::fs::File::create(dest)
        .with_context(|| format!("Failed to create file {}", dest.display()))?;

    file.write_all(&bytes)
        .with_context(|| format!("Failed to write to {}", dest.display()))?;

    log::info!("Downloaded {} bytes to {}", bytes.len(), dest.display());
    Ok(())
}

/// Resolve an artifact: use local path if provided, otherwise download from the default URL.
/// Returns the path to the resolved artifact.
pub fn resolve_artifact(
    local_path: Option<&Path>,
    default_url: &str,
    work_dir: &Path,
    filename: &str,
) -> anyhow::Result<PathBuf> {
    match local_path {
        Some(path) => {
            anyhow::ensure!(
                path.exists(),
                "Provided path does not exist: {}",
                path.display()
            );
            log::info!("Using local artifact: {}", path.display());
            Ok(path.to_path_buf())
        }
        None => {
            let dest = work_dir.join(filename);
            download_file(default_url, &dest)?;
            Ok(dest)
        }
    }
}

/// Run an external command and return its output. Fails if the command exits with non-zero status.
pub fn run_command(cmd: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    log::info!("Running: {} {}", cmd, args.join(" "));

    let output = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("Failed to execute: {} {}", cmd, args.join(" ")))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !stdout.is_empty() {
        log::debug!("stdout: {}", stdout);
    }
    if !stderr.is_empty() {
        log::debug!("stderr: {}", stderr);
    }

    if !output.status.success() {
        bail!(
            "Command `{} {}` failed (exit {}): {}",
            cmd,
            args.join(" "),
            output.status,
            stderr
        );
    }

    Ok(output)
}

/// Run an external command, returning the output regardless of exit status.
/// Does not fail on non-zero exit code — caller decides how to handle it.
pub fn run_command_quiet(cmd: &str, args: &[&str]) -> anyhow::Result<std::process::Output> {
    log::debug!("Running (quiet): {} {}", cmd, args.join(" "));

    let output = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("Failed to execute: {} {}", cmd, args.join(" ")))?;

    Ok(output)
}

/// Copy a config file from `src` to `dest`, optionally replacing `{{KAFKA_BROKERS}}` placeholder.
pub fn copy_config_with_broker_replace(
    src: &Path,
    dest: &Path,
    kafka_brokers: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(src.exists(), "Config file not found: {}", src.display());

    let content = std::fs::read_to_string(src)
        .with_context(|| format!("Failed to read config file {}", src.display()))?;

    let content = content.replace("{{KAFKA_BROKERS}}", kafka_brokers);

    std::fs::write(dest, &content)
        .with_context(|| format!("Failed to write config to {}", dest.display()))?;

    log::info!("Config written: {} -> {}", src.display(), dest.display());
    Ok(())
}

/// Copy a file from `src` to `dest` without modification.
pub fn copy_file(src: &Path, dest: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(src.exists(), "Source file not found: {}", src.display());

    std::fs::copy(src, dest)
        .with_context(|| format!("Failed to copy {} -> {}", src.display(), dest.display()))?;

    log::info!("Copied: {} -> {}", src.display(), dest.display());
    Ok(())
}

/// Get the directory where the binary is located.
/// Used to resolve default config file paths relative to the binary.
pub fn get_bin_dir() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("Failed to determine executable path")?;
    let dir = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Failed to determine executable directory"))?;
    Ok(dir.to_path_buf())
}

/// Get or create a working directory for temporary downloads.
pub fn get_work_dir() -> anyhow::Result<PathBuf> {
    let dir = std::env::temp_dir().join("logster-integrator");
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("Failed to create work directory: {}", dir.display()))?;
    Ok(dir)
}

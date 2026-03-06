use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "logster-integrator",
    version,
    about = "Automates endpoint setup for Logster security monitoring"
)]
pub struct CliArgs {
    /// Kafka broker address(es), comma-separated (e.g., "broker1:9092,broker2:9092")
    #[arg(long)]
    pub kafka_brokers: String,

    // --- Windows-specific options ---
    /// Path to sysmon-config.xml
    #[arg(long)]
    pub sysmon_config: Option<PathBuf>,

    /// Path to winlogbeat.yml config file (defaults to ./winlogbeat.yml)
    #[arg(long)]
    pub winlogbeat_config: Option<PathBuf>,

    /// Path to a pre-downloaded Sysmon installer (skips download if provided)
    #[arg(long)]
    pub sysmon_path: Option<PathBuf>,

    /// Path to a pre-downloaded Winlogbeat zip archive (skips download if provided)
    #[arg(long)]
    pub winlogbeat_path: Option<PathBuf>,

    // --- Linux-specific options ---
    /// Path to auditd rules file (defaults to ./audit.rules)
    #[arg(long)]
    pub auditd_rules: Option<PathBuf>,

    /// Path to rsyslog config file (defaults to ./rsyslog-logster.conf)
    #[arg(long)]
    pub rsyslog_config: Option<PathBuf>,
}

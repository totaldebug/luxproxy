use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use console::style;
use dialoguer::{Confirm, Input, Password, Select};

use luxproxy_diag::probe::{probe_dongle_http, run_diagnostics, LogEntry, ProbeConfig};
use luxproxy_diag::psk::{
  compile_time_cipher_suite, compile_time_github_repo, derive_psk, has_compile_time_psk_defaults,
  parse_psk_hex, try_compile_time_credentials, ConcatOrder, HashAlgorithm, PskCredentials,
  PskSource,
};
use luxproxy_diag::redact::Redactor;
use luxproxy_diag::report::{
  build_github_issue_url, is_gh_cli_ready, open_url_in_browser, submit_via_gh_cli,
  DiagnosticReport, HardwareDetails, DEFAULT_GITHUB_REPO,
};

#[derive(Parser, Debug)]
#[command(
  name = "luxproxy-diag",
  version,
  about = "Read-only diagnostic tool to test local TLS-PSK connectivity to encrypted LuxPower dongles"
)]
struct Cli {
  /// Dongle IP address (e.g. 192.168.1.50 or 10.10.10.1 for setup AP)
  #[arg(long, env = "LUXPROXY_HOST")]
  host: Option<String>,

  /// Dongle TCP port
  #[arg(long, env = "LUXPROXY_PORT", default_value_t = 8000)]
  port: u16,

  /// 10-character dongle serial number (redacted from output reports)
  #[arg(long, env = "LUXPROXY_DONGLE_SN")]
  dongle_sn: Option<String>,

  /// 10-character inverter serial number (optional; defaults to 0000000000 broadcast)
  #[arg(long, env = "LUXPROXY_INVERTER_SN")]
  inverter_sn: Option<String>,

  /// Dongle type (e.g. "E-WIFI ENC", "E-LAN ENC", "E-WIFI", "E-LAN")
  #[arg(long, env = "LUXPROXY_DONGLE_TYPE")]
  dongle_type: Option<String>,

  /// Connection mode ("Home LAN" or "Setup Wi-Fi AP (10.10.10.1)")
  #[arg(long, env = "LUXPROXY_CONNECTION_MODE")]
  connection_mode: Option<String>,

  /// Inverter brand and model (e.g. "LuxPower SNA 5000", "EG4 6000XP")
  #[arg(long, env = "LUXPROXY_INVERTER_MODEL")]
  inverter_model: Option<String>,

  /// Inverter firmware version if known
  #[arg(long, env = "LUXPROXY_FIRMWARE")]
  firmware: Option<String>,

  /// Dongle module / software version if known (e.g. EMW1290 / ATV1.20@MX1290)
  #[arg(long, env = "LUXPROXY_DONGLE_FIRMWARE")]
  dongle_firmware: Option<String>,

  /// TLS-PSK identity string (redacted from output reports)
  #[arg(long, env = "LUXPROXY_PSK_IDENTITY")]
  psk_identity: Option<String>,

  /// Raw TLS-PSK key in hex (redacted from output reports)
  #[arg(long, env = "LUXPROXY_PSK_HEX")]
  psk_hex: Option<String>,

  /// Salt used to derive PSK from dongle serial (alternative to --psk-hex)
  #[arg(long, env = "LUXPROXY_PSK_SALT")]
  psk_salt: Option<String>,

  /// Hash algorithm for PSK derivation: sha256, sha1, md5, sha512, hmac-sha256
  #[arg(long, env = "LUXPROXY_PSK_HASH_ALG", default_value = "sha256")]
  psk_hash_alg: String,

  /// Concatenation order for PSK derivation: sn+salt or salt+sn
  #[arg(long, env = "LUXPROXY_PSK_CONCAT_ORDER", default_value = "sn+salt")]
  psk_concat_order: String,

  /// Optional truncation length in bytes for derived PSK (e.g. 16 or 32)
  #[arg(long, env = "LUXPROXY_PSK_BYTES")]
  psk_bytes: Option<usize>,

  /// Preferred OpenSSL cipher suite to try first (e.g. PSK-AES128-CBC-SHA)
  #[arg(long, env = "LUXPROXY_CIPHER_SUITE")]
  cipher_suite: Option<String>,

  /// Idle duration in seconds for the session persistence check
  #[arg(long, env = "LUXPROXY_IDLE_SECS", default_value_t = 10)]
  idle_secs: u64,

  /// Skip the idle persistence and reconnect check
  #[arg(long, env = "LUXPROXY_SKIP_IDLE_TEST", default_value_t = false)]
  skip_idle_test: bool,

  /// Output directory for saved diagnostic reports
  #[arg(long, env = "LUXPROXY_OUTPUT_DIR", default_value = ".")]
  output_dir: PathBuf,

  /// Target GitHub repository (owner/repo) for issue submission
  #[arg(long, env = "LUXPROXY_GITHUB_REPO")]
  github_repo: Option<String>,

  /// Run without interactive prompts (ideal for Docker / Home Assistant Add-on)
  #[arg(long, env = "LUXPROXY_NON_INTERACTIVE", default_value_t = false)]
  non_interactive: bool,

  /// Print the full redacted Markdown report to stdout at the end
  #[arg(long, env = "LUXPROXY_PRINT_REPORT", default_value_t = false)]
  print_report: bool,
}

fn print_banner() {
  println!();
  println!(
    "{}",
    style("================================================================").cyan()
  );
  println!(
    "{}",
    style("  LuxPower Encrypted Dongle Diagnostic Tool (luxproxy-diag)")
      .bold()
      .cyan()
  );
  println!(
    "{}",
    style("================================================================").cyan()
  );
  println!();
  println!("What this tool does:");
  println!("  1. Asks a few simple questions about your inverter and dongle.");
  println!("  2. Checks if your dongle can be reached locally over your network.");
  println!("  3. Tests an encrypted TLS-PSK connection and sends a READ-ONLY request.");
  println!("  4. Automatically hides sensitive details (serial numbers, PSK, IP)");
  println!("     and creates a report you can share on GitHub.");
  println!();
  println!(
    "{}",
    style("Safety note: This tool is 100% READ-ONLY. It never changes inverter settings.")
      .green()
      .bold()
  );
  println!();
}

fn print_stage_header(step: u8, total: u8, title: &str) {
  println!();
  println!(
    "{} {}",
    style(format!("[Stage {step}/{total}]")).bold().yellow(),
    style(title).bold()
  );
  println!(
    "{}",
    style("----------------------------------------------------------------").dim()
  );
}

fn print_log_event(entry: &LogEntry) {
  let badge = match entry.level.as_str() {
    "OK" => style("[OK]  ").green().bold(),
    "WARN" => style("[WARN]").yellow().bold(),
    "FAIL" => style("[FAIL]").red().bold(),
    _ => style("[INFO]").cyan(),
  };
  println!(
    "  {} [{}] {}",
    badge,
    style(&entry.stage).dim(),
    entry.message
  );
}

fn resolve_psk_interactive(
  cli: &Cli,
  dongle_sn: &str,
  redactor: &mut Redactor,
) -> Result<Option<PskCredentials>, String> {
  // 1. Explicit CLI/env raw PSK hex
  if let Some(hex_str) = &cli.psk_hex {
    let identity = match &cli.psk_identity {
      Some(id) if !id.trim().is_empty() => id.trim().to_string(),
      _ if !cli.non_interactive => Input::<String>::new()
        .with_prompt("TLS-PSK Identity")
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?,
      _ => return Err("--psk-hex requires --psk-identity in non-interactive mode".to_string()),
    };
    let key_bytes = parse_psk_hex(hex_str)?;
    return Ok(Some(PskCredentials {
      identity,
      key_bytes,
      source: PskSource::ManualHex,
    }));
  }

  // 2. Explicit CLI/env salt derivation
  if let Some(salt) = &cli.psk_salt {
    redactor.add_secret_text(salt);
    let identity = match &cli.psk_identity {
      Some(id) if !id.trim().is_empty() => id.trim().to_string(),
      _ if !cli.non_interactive => Input::<String>::new()
        .with_prompt("TLS-PSK Identity")
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?,
      _ => return Err("--psk-salt requires --psk-identity in non-interactive mode".to_string()),
    };
    let alg = HashAlgorithm::parse(&cli.psk_hash_alg)?;
    let order = ConcatOrder::parse(&cli.psk_concat_order)?;
    let key_bytes = derive_psk(dongle_sn, salt, alg, order, cli.psk_bytes)?;
    return Ok(Some(PskCredentials {
      identity,
      key_bytes,
      source: PskSource::RuntimeDerived,
    }));
  }

  // 3. Compile-time baked derivation defaults (maintainer test builds)
  if let Some(creds) = try_compile_time_credentials(dongle_sn)? {
    println!(
      "  {} Automatically derived per-dongle PSK from your dongle serial ({} bytes).",
      style("[OK]").green().bold(),
      creds.key_bytes.len()
    );
    return Ok(Some(creds));
  }

  // 4. Non-interactive without credentials -> run TCP + plain check only
  if cli.non_interactive {
    return Ok(None);
  }

  // 5. Interactive prompt for public source builds without baked-in vendor parameters
  println!();
  println!(
    "  {}",
    style("This build does not have vendor PSK derivation parameters baked in.").yellow()
  );
  println!("  To test the encrypted TLS-PSK handshake, you can supply your PSK details now,");
  println!("  or skip PSK to run the basic TCP and plain-protocol checks only.");
  println!();

  let choices = &[
    "Enter PSK Identity + PSK Hex directly",
    "Derive PSK from dongle serial + Salt + Hash Algorithm",
    "Skip TLS-PSK (run TCP & plain-protocol check only)",
  ];
  let selection = Select::new()
    .with_prompt("How would you like to provide TLS-PSK credentials?")
    .items(choices)
    .default(0)
    .interact()
    .map_err(|e| format!("prompt error: {e}"))?;

  match selection {
    0 => {
      let identity: String = Input::new()
        .with_prompt("TLS-PSK Identity")
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?;
      let psk_hex: String = Password::new()
        .with_prompt("TLS-PSK Key (hex, input hidden)")
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      let key_bytes = parse_psk_hex(&psk_hex)?;
      Ok(Some(PskCredentials {
        identity: identity.trim().to_string(),
        key_bytes,
        source: PskSource::ManualHex,
      }))
    }
    1 => {
      let identity: String = Input::new()
        .with_prompt("TLS-PSK Identity")
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?;
      let salt: String = Password::new()
        .with_prompt("Derivation Salt (input hidden)")
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      redactor.add_secret_text(&salt);
      let alg_options = &["sha256", "sha1", "md5", "sha512", "hmac-sha256"];
      let alg_idx = Select::new()
        .with_prompt("Hash algorithm")
        .items(alg_options)
        .default(0)
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      let order_options = &["sn+salt", "salt+sn"];
      let order_idx = Select::new()
        .with_prompt("Concatenation order")
        .items(order_options)
        .default(0)
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      let trunc_str: String = Input::new()
        .with_prompt("Truncate PSK to N bytes? (leave blank for full digest)")
        .allow_empty(true)
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?;
      let truncate = if trunc_str.trim().is_empty() {
        None
      } else {
        Some(
          trunc_str
            .trim()
            .parse::<usize>()
            .map_err(|e| format!("invalid byte length: {e}"))?,
        )
      };
      let alg = HashAlgorithm::parse(alg_options[alg_idx])?;
      let order = ConcatOrder::parse(order_options[order_idx])?;
      let key_bytes = derive_psk(dongle_sn, &salt, alg, order, truncate)?;
      Ok(Some(PskCredentials {
        identity: identity.trim().to_string(),
        key_bytes,
        source: PskSource::RuntimeDerived,
      }))
    }
    _ => Ok(None),
  }
}

fn run() -> Result<(), String> {
  let cli = Cli::parse();
  let mut redactor = Redactor::new();

  print_banner();
  if has_compile_time_psk_defaults() {
    println!(
      "  {} Built with pre-configured PSK derivation support (no manual PSK needed).",
      style("[INFO]").cyan()
    );
  }

  // Stage 1: Collect inverter & dongle details
  print_stage_header(1, 4, "Inverter & Dongle Details");

  let dongle_type = match &cli.dongle_type {
    Some(v) => v.clone(),
    None if cli.non_interactive => "Unknown".to_string(),
    None => {
      let types = &[
        "E-WIFI ENC (Encrypted Wi-Fi)",
        "E-LAN ENC (Encrypted Ethernet)",
        "E-WIFI (Standard Wi-Fi)",
        "E-LAN (Standard Ethernet)",
        "Other / Not sure",
      ];
      let idx = Select::new()
        .with_prompt("Which dongle model do you have? (check the sticker on the dongle)")
        .items(types)
        .default(0)
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      types[idx].to_string()
    }
  };

  let connection_mode = match &cli.connection_mode {
    Some(v) => v.clone(),
    None if cli.non_interactive => "Home LAN".to_string(),
    None => {
      let modes = &[
        "Home LAN (connected to my router)",
        "Dongle Setup Wi-Fi Hotspot (10.10.10.1)",
      ];
      let idx = Select::new()
        .with_prompt("How is this computer connected to the dongle right now?")
        .items(modes)
        .default(0)
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      modes[idx].to_string()
    }
  };

  let default_host = if connection_mode.contains("10.10.10.1") {
    "10.10.10.1"
  } else {
    ""
  };

  let host = match &cli.host {
    Some(v) => v.trim().to_string(),
    None if cli.non_interactive => {
      return Err("--host (or LUXPROXY_HOST) is required in non-interactive mode".to_string());
    }
    None => {
      let mut prompt =
        Input::<String>::new().with_prompt("Dongle IP address (e.g. 192.168.1.50 or 10.10.10.1)");
      if !default_host.is_empty() {
        prompt = prompt.default(default_host.to_string());
      }
      prompt
        .interact_text()
        .map_err(|e| format!("prompt error: {e}"))?
        .trim()
        .to_string()
    }
  };

  let dongle_sn = match &cli.dongle_sn {
    Some(v) => v.trim().to_string(),
    None if cli.non_interactive => {
      return Err(
        "--dongle-sn (or LUXPROXY_DONGLE_SN) is required in non-interactive mode".to_string(),
      );
    }
    None => Input::<String>::new()
      .with_prompt("Dongle Serial Number (10 chars on sticker, e.g. BA12345678 - will be redacted)")
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?
      .trim()
      .to_string(),
  };

  let inverter_sn = match &cli.inverter_sn {
    Some(v) if !v.trim().is_empty() => v.trim().to_string(),
    _ if cli.non_interactive => dongle_sn.clone(),
    _ => Input::<String>::new()
      .with_prompt("Inverter Serial Number (optional - press Enter to use dongle serial)")
      .default(dongle_sn.clone())
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?
      .trim()
      .to_string(),
  };

  let mut inverter_model = match &cli.inverter_model {
    Some(v) => v.clone(),
    None if cli.non_interactive => "Auto-detect".to_string(),
    None => Input::<String>::new()
      .with_prompt(
        "Inverter brand & model (e.g. LuxPower SNA 5000, EG4 6000XP - press Enter to auto-detect)",
      )
      .default("Auto-detect".to_string())
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?,
  };

  let mut firmware_version = match &cli.firmware {
    Some(v) => v.clone(),
    None if cli.non_interactive => "Auto-detect".to_string(),
    None => Input::<String>::new()
      .with_prompt("Inverter firmware version (optional - press Enter to auto-detect)")
      .default("Auto-detect".to_string())
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?,
  };

  let mut dongle_firmware = match &cli.dongle_firmware {
    Some(v) => v.clone(),
    None if cli.non_interactive => "Auto-detect".to_string(),
    None => Input::<String>::new()
      .with_prompt(
        "Dongle module / firmware version (optional - press Enter to auto-detect from port 80)",
      )
      .default("Auto-detect".to_string())
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?,
  };

  let psk = resolve_psk_interactive(&cli, &dongle_sn, &mut redactor)?;

  let preferred_cipher = cli
    .cipher_suite
    .clone()
    .or_else(|| compile_time_cipher_suite().map(String::from));

  // Stage 2: Run network & TLS-PSK probes
  print_stage_header(2, 4, "Running Connection & TLS-PSK Diagnostics");
  println!("  Please wait while each check runs. Nothing is being written to your inverter.");
  println!();

  let probe_config = ProbeConfig {
    host: host.clone(),
    port: cli.port,
    dongle_serial: dongle_sn.clone(),
    inverter_serial: inverter_sn.clone(),
    psk,
    preferred_cipher,
    connect_timeout: Duration::from_secs(5),
    read_timeout: Duration::from_secs(5),
    idle_test_duration: Duration::from_secs(cli.idle_secs),
    skip_idle_test: cli.skip_idle_test,
  };

  let mut outcome = run_diagnostics(&probe_config, &mut redactor, print_log_event);

  let is_unspecified = |s: &str| {
    let lower = s.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "unknown" || lower == "auto-detect" || lower == "not specified"
  };
  if let Some(detected) = outcome.detected_inverter() {
    if is_unspecified(&inverter_model) {
      inverter_model = format!("{} (auto-detected)", detected.model_guess);
      println!(
        "  {} [DETECT] Auto-detected inverter model: {}",
        style("[OK]  ").green().bold(),
        inverter_model
      );
    }
    if is_unspecified(&firmware_version) {
      firmware_version = format!("{} (auto-detected)", detected.firmware_version);
      println!(
        "  {} [DETECT] Auto-detected inverter firmware: {}",
        style("[OK]  ").green().bold(),
        firmware_version
      );
    }
  } else {
    if is_unspecified(&inverter_model) {
      inverter_model = "Unknown (could not auto-detect)".to_string();
    }
    if is_unspecified(&firmware_version) {
      firmware_version = "Unknown (could not auto-detect)".to_string();
    }
  }

  if is_unspecified(&dongle_firmware) {
    // If port 80 requires Basic Auth, offer to log in interactively to fetch dongle firmware.
    let needs_web_auth = outcome
      .dongle_http
      .as_ref()
      .map(|d| d.auth_required && d.summary_string().is_none())
      .unwrap_or(false);
    if needs_web_auth && !cli.non_interactive {
      let realm_label = outcome
        .dongle_http
        .as_ref()
        .and_then(|d| d.auth_realm.as_deref())
        .map(|r| format!(" (realm=\"{r}\")"))
        .unwrap_or_default();
      let try_login = Confirm::new()
        .with_prompt(format!(
          "Dongle web portal on port 80{realm_label} requires a login. Enter credentials to auto-detect dongle firmware?"
        ))
        .default(false)
        .interact()
        .map_err(|e| format!("prompt error: {e}"))?;
      if try_login {
        let user: String = Input::new()
          .with_prompt("Dongle web UI username")
          .default("admin".to_string())
          .interact_text()
          .map_err(|e| format!("prompt error: {e}"))?;
        let pass: String = Password::new()
          .with_prompt("Dongle web UI password (input hidden, never saved)")
          .interact()
          .map_err(|e| format!("prompt error: {e}"))?;
        redactor.add_secret_text(&pass);
        let auth_info = probe_dongle_http(&host, Some((user.trim(), pass.as_str())));
        if let Some(summary) = auth_info.summary_string() {
          println!(
            "  {} [DONGLE] Authenticated and detected dongle info: {summary}.",
            style("[OK]  ").green().bold()
          );
        } else {
          println!(
            "  {} [DONGLE] {}",
            style("[WARN]").yellow().bold(),
            auth_info.notes
          );
        }
        outcome.dongle_http = Some(auth_info);
      }
    }

    if let Some(summary) = outcome
      .dongle_http
      .as_ref()
      .and_then(|d| d.summary_string())
    {
      dongle_firmware = format!("{summary} (auto-detected)");
      println!(
        "  {} [DETECT] Auto-detected dongle firmware: {}",
        style("[OK]  ").green().bold(),
        dongle_firmware
      );
    } else if let Some(realm) = outcome
      .dongle_http
      .as_ref()
      .and_then(|d| d.auth_realm.as_deref())
    {
      dongle_firmware = format!("Unknown (HTTP port 80 realm=\"{realm}\", login required)");
    } else {
      dongle_firmware = "Unknown (could not auto-detect)".to_string();
    }
  }

  let detected_inv_serial_redacted = outcome
    .inner_exchanges
    .iter()
    .filter_map(|e| e.parsed_frame.as_ref())
    .find_map(|f| f.inverter_serial_redacted.clone())
    .or_else(|| {
      outcome
        .plain_protocol
        .parsed_frame
        .as_ref()
        .and_then(|f| f.inverter_serial_redacted.clone())
    })
    .unwrap_or_else(|| Redactor::redact_serial(&inverter_sn));

  // Stage 3: Quick user observation & report generation
  print_stage_header(3, 4, "Cloud Check & Redacted Report Generation");

  let (cloud_stayed_online, user_notes) = if cli.non_interactive {
    ("Not checked (non-interactive)".to_string(), String::new())
  } else {
    let cloud_opts = &[
      "Did not check",
      "Yes - LuxPower app / cloud stayed online",
      "No - LuxPower app / cloud went offline during test",
    ];
    let idx = Select::new()
      .with_prompt("Did the official LuxPower cloud app stay online during this test?")
      .items(cloud_opts)
      .default(0)
      .interact()
      .map_err(|e| format!("prompt error: {e}"))?;
    let notes: String = Input::new()
      .with_prompt("Any extra notes to include in the report? (optional)")
      .allow_empty(true)
      .interact_text()
      .map_err(|e| format!("prompt error: {e}"))?;
    (cloud_opts[idx].to_string(), notes)
  };

  let hardware = HardwareDetails {
    dongle_type,
    connection_mode,
    inverter_model,
    firmware_version,
    dongle_firmware,
    host_redacted: Redactor::redact_ip(&host),
    port: cli.port,
    dongle_serial_redacted: Redactor::redact_serial(&dongle_sn),
    inverter_serial_redacted: detected_inv_serial_redacted,
    cloud_stayed_online,
    user_notes,
  };

  let report = DiagnosticReport::new(hardware, outcome);
  let markdown = report.to_redacted_markdown(&redactor);
  let json = report.to_redacted_json(&redactor)?;

  fs::create_dir_all(&cli.output_dir)
    .map_err(|e| format!("failed to create output directory: {e}"))?;

  let stamp = Utc::now().format("%Y%m%d-%H%M%S");
  let md_filename = format!("luxproxy-report-{stamp}.md");
  let json_filename = format!("luxproxy-report-{stamp}.json");
  let md_path = cli.output_dir.join(&md_filename);
  let json_path = cli.output_dir.join(&json_filename);

  fs::write(&md_path, &markdown).map_err(|e| {
    format!(
      "failed to write Markdown report to {}: {e}",
      md_path.display()
    )
  })?;
  fs::write(&json_path, &json).map_err(|e| {
    format!(
      "failed to write JSON report to {}: {e}",
      json_path.display()
    )
  })?;

  println!(
    "  {} Verdict: {}",
    style("[DONE]").green().bold(),
    style(&report.outcome.proxy_feasible).bold()
  );
  println!(
    "  {} Saved redacted Markdown report: {}",
    style("[FILE]").cyan().bold(),
    md_path.display()
  );
  println!(
    "  {} Saved redacted JSON report:     {}",
    style("[FILE]").cyan().bold(),
    json_path.display()
  );

  if cli.print_report {
    println!();
    println!("==================== BEGIN REDACTED REPORT ====================");
    println!("{markdown}");
    println!("===================== END REDACTED REPORT =====================");
  }

  // Stage 4: GitHub submission
  print_stage_header(4, 4, "Submit Report to GitHub");
  let repo = cli
    .github_repo
    .as_deref()
    .or(compile_time_github_repo())
    .unwrap_or(DEFAULT_GITHUB_REPO);
  let issue_title = report.issue_title();
  let (issue_url, truncated) = build_github_issue_url(repo, &issue_title, &markdown, &md_filename);

  if cli.non_interactive {
    println!("  Running in non-interactive mode.");
    println!("  To share your results, open this URL in a browser and attach `{md_filename}`:");
    println!("  {issue_url}");
    return Ok(());
  }

  if is_gh_cli_ready() {
    let use_gh = Confirm::new()
      .with_prompt(format!(
        "GitHub CLI (`gh`) is logged in. Submit this redacted report directly to `{repo}` now?"
      ))
      .default(true)
      .interact()
      .map_err(|e| format!("prompt error: {e}"))?;
    if use_gh {
      match submit_via_gh_cli(repo, &issue_title, &md_path) {
        Ok(url) => {
          println!(
            "  {} Issue created successfully: {}",
            style("[OK]").green().bold(),
            url
          );
          return Ok(());
        }
        Err(e) => {
          println!(
            "  {} Automatic `gh` submission failed ({e}). Falling back to browser URL.",
            style("[WARN]").yellow().bold()
          );
        }
      }
    }
  }

  let open_browser = Confirm::new()
    .with_prompt(format!(
      "Open a pre-filled GitHub Issue form for `{repo}` in your web browser?"
    ))
    .default(true)
    .interact()
    .map_err(|e| format!("prompt error: {e}"))?;

  if open_browser {
    if truncated {
      println!(
        "  {} The full report is slightly larger than a browser URL allows.",
        style("[NOTE]").yellow().bold()
      );
      println!(
        "  Please drag and drop (or copy/paste) `{}` into the GitHub issue box.",
        md_path.display()
      );
    }
    if let Err(e) = open_url_in_browser(&issue_url) {
      println!(
        "  {} Could not open browser automatically ({e}).",
        style("[WARN]").yellow().bold()
      );
      println!("  Open this link manually:\n  {issue_url}");
    } else {
      println!(
        "  {} Opened GitHub Issue page in your browser!",
        style("[OK]").green().bold()
      );
    }
  } else {
    println!("  No problem! Whenever you are ready to share your findings:");
    println!("    1. Go to https://github.com/{repo}/issues/new");
    println!(
      "    2. Paste or drag-and-drop `{}` into the issue body.",
      md_path.display()
    );
  }

  println!();
  println!("Thank you for helping test encrypted LuxPower dongle support!");
  Ok(())
}

fn main() {
  if let Err(err) = run() {
    eprintln!("{} {err}", style("Error:").red().bold());
    std::process::exit(1);
  }
}

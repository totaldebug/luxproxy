use std::path::Path;
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::probe::DiagnosticOutcome;
use crate::redact::Redactor;

pub const DEFAULT_GITHUB_REPO: &str = "totaldebug/luxproxy";
const MAX_URL_BODY_ENCODED_LEN: usize = 5500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareDetails {
  pub dongle_type: String,
  pub connection_mode: String,
  pub inverter_model: String,
  pub firmware_version: String,
  pub dongle_firmware: String,
  pub host_redacted: String,
  pub port: u16,
  pub dongle_serial_redacted: String,
  pub inverter_serial_redacted: String,
  pub cloud_stayed_online: String,
  pub user_notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
  pub tool_name: String,
  pub tool_version: String,
  pub generated_at_utc: String,
  pub client_os: String,
  pub client_arch: String,
  pub hardware: HardwareDetails,
  pub outcome: DiagnosticOutcome,
}

impl DiagnosticReport {
  pub fn new(hardware: HardwareDetails, outcome: DiagnosticOutcome) -> Self {
    Self {
      tool_name: env!("CARGO_PKG_NAME").to_string(),
      tool_version: env!("CARGO_PKG_VERSION").to_string(),
      generated_at_utc: Utc::now().to_rfc3339(),
      client_os: std::env::consts::OS.to_string(),
      client_arch: std::env::consts::ARCH.to_string(),
      hardware,
      outcome,
    }
  }

  pub fn issue_title(&self) -> String {
    format!(
      "[Dongle Report] {} ({}) - {}",
      self.hardware.dongle_type, self.hardware.connection_mode, self.outcome.proxy_feasible
    )
  }

  pub fn to_redacted_json(&self, redactor: &Redactor) -> Result<String, String> {
    let raw = serde_json::to_string_pretty(self)
      .map_err(|e| format!("failed to serialize report JSON: {e}"))?;
    Ok(redactor.scrub_text(&raw))
  }

  pub fn to_redacted_markdown(&self, redactor: &Redactor) -> String {
    let mut md = String::new();
    md.push_str("## LuxPower Encrypted Dongle Diagnostic Report\n\n");
    md.push_str(&format!(
      "- **Result:** `{}`\n",
      self.outcome.proxy_feasible
    ));
    md.push_str(&format!(
      "- **Tool:** `{} v{}` ({}/{})\n",
      self.tool_name, self.tool_version, self.client_os, self.client_arch
    ));
    md.push_str(&format!(
      "- **Timestamp (UTC):** `{}`\n\n",
      self.generated_at_utc
    ));

    md.push_str("### Hardware & Setup\n\n");
    md.push_str("| Field | Value |\n");
    md.push_str("| :--- | :--- |\n");
    md.push_str(&format!(
      "| Dongle Type | {} |\n",
      self.hardware.dongle_type
    ));
    md.push_str(&format!(
      "| Connection Mode | {} |\n",
      self.hardware.connection_mode
    ));
    md.push_str(&format!(
      "| Inverter Model | {} |\n",
      self.hardware.inverter_model
    ));
    md.push_str(&format!(
      "| Inverter Firmware | {} |\n",
      self.hardware.firmware_version
    ));
    md.push_str(&format!(
      "| Dongle Module / Firmware | {} |\n",
      self.hardware.dongle_firmware
    ));
    md.push_str(&format!(
      "| Target Host / Port | `{}` : `{}` |\n",
      self.hardware.host_redacted, self.hardware.port
    ));
    md.push_str(&format!(
      "| Dongle Serial (Redacted) | `{}` |\n",
      self.hardware.dongle_serial_redacted
    ));
    md.push_str(&format!(
      "| Inverter Serial (Redacted) | `{}` |\n",
      self.hardware.inverter_serial_redacted
    ));
    md.push_str(&format!(
      "| Cloud App Stayed Online? | {} |\n\n",
      self.hardware.cloud_stayed_online
    ));

    if !self.hardware.user_notes.trim().is_empty() {
      md.push_str(&format!(
        "**Notes:** {}\n\n",
        self.hardware.user_notes.trim()
      ));
    }

    md.push_str("### Probe Summary\n\n");
    md.push_str("| Stage | Status | Details |\n");
    md.push_str("| :--- | :--- | :--- |\n");
    md.push_str(&format!(
      "| 1. TCP Reachability | {} | {} |\n",
      if self.outcome.tcp.reachable {
        "PASS"
      } else {
        "FAIL"
      },
      if let Some(ms) = self.outcome.tcp.latency_ms {
        format!("Connected in {ms} ms")
      } else {
        self
          .outcome
          .tcp
          .error
          .clone()
          .unwrap_or_else(|| "Unreachable".to_string())
      }
    ));
    md.push_str(&format!(
      "| 2. Plain TCP DataFrame | {} | {} |\n",
      if self.outcome.plain_protocol.valid_dataframe {
        "UNENCRYPTED REPLY"
      } else if self.outcome.plain_protocol.attempted {
        "NO PLAIN REPLY"
      } else {
        "SKIPPED"
      },
      self.outcome.plain_protocol.notes
    ));
    md.push_str(&format!(
      "| 3. TLS-PSK Handshake | {} | {} |\n",
      if self.outcome.tls_psk.handshake_succeeded {
        "PASS"
      } else if self.outcome.plain_protocol.valid_dataframe {
        "SKIPPED (unencrypted dongle)"
      } else if !self.outcome.tcp.reachable {
        "SKIPPED (TCP unreachable)"
      } else if self.outcome.tls_psk.psk_configured {
        "FAIL"
      } else {
        "SKIPPED (no PSK)"
      },
      if self.outcome.tls_psk.handshake_succeeded {
        format!(
          "{} / {} (PSK source: {:?}, {} bytes)",
          self
            .outcome
            .tls_psk
            .negotiated_tls_version
            .as_deref()
            .unwrap_or("unknown"),
          self
            .outcome
            .tls_psk
            .negotiated_cipher
            .as_deref()
            .unwrap_or("unknown"),
          self.outcome.tls_psk.psk_source,
          self.outcome.tls_psk.psk_byte_length.unwrap_or(0)
        )
      } else {
        format!(
          "{} cipher profile(s) tested",
          self.outcome.tls_psk.attempts.len()
        )
      }
    ));

    let valid_inner = self
      .outcome
      .inner_exchanges
      .iter()
      .filter(|e| e.valid_dataframe)
      .count();
    md.push_str(&format!(
      "| 4. Inner DataFrame | {} | {}/{} probes returned valid DataFrame |\n",
      if valid_inner > 0 {
        "PASS"
      } else if self.outcome.inner_exchanges.is_empty() {
        "SKIPPED"
      } else {
        "FAIL"
      },
      valid_inner,
      self.outcome.inner_exchanges.len()
    ));
    md.push_str(&format!(
      "| 5. Idle & Reconnect | {} | {} |\n\n",
      if !self.outcome.stability.attempted {
        "SKIPPED"
      } else if self.outcome.stability.post_idle_read_succeeded
        && self.outcome.stability.reconnect_succeeded
      {
        "PASS"
      } else {
        "PARTIAL / FAIL"
      },
      self.outcome.stability.notes
    ));

    if !self.outcome.tls_psk.attempts.is_empty() {
      md.push_str("### TLS-PSK Cipher Attempts\n\n");
      md.push_str("| Cipher Profile | Result | Negotiated | Time (ms) | Error |\n");
      md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
      for att in &self.outcome.tls_psk.attempts {
        md.push_str(&format!(
          "| `{}` | {} | {} | {} | {} |\n",
          att.cipher_list,
          if att.succeeded { "PASS" } else { "FAIL" },
          att.negotiated_cipher.as_deref().unwrap_or("-"),
          att
            .handshake_ms
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string()),
          att
            .error
            .as_deref()
            .unwrap_or("-")
            .replace('|', "/")
            .replace('\n', " ")
        ));
      }
      md.push('\n');
    }

    if !self.outcome.inner_exchanges.is_empty() {
      md.push_str("### Inner DataFrame Exchanges (Redacted)\n\n");
      for ex in &self.outcome.inner_exchanges {
        md.push_str(&format!(
          "- **{}**: sent {} bytes, received {} bytes, valid={}, rtt={} ms\n",
          ex.label,
          ex.sent_bytes,
          ex.received_bytes,
          ex.valid_dataframe,
          ex.round_trip_ms
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string())
        ));
        if let Some(frame) = &ex.parsed_frame {
          md.push_str(&format!(
            "  - Protocol v{}, func `{}`, CRC valid: `{:?}`, register bytes: `{:?}`\n",
            frame.protocol_version,
            frame.tcp_function_name,
            frame.crc_valid,
            frame.register_byte_count
          ));
        }
        if let Some(err) = &ex.error {
          md.push_str(&format!("  - Error: `{err}`\n"));
        }
        md.push_str(&format!(
          "  - Request (redacted): `{}`\n",
          ex.request_hex_redacted
        ));
        if let Some(resp) = &ex.response_hex_redacted {
          md.push_str(&format!("  - Response (redacted): `{resp}`\n"));
        }
        if let Some(frame) = &ex.parsed_frame {
          if let Some(regs) = &frame.registers {
            let start = usize::from(frame.start_register.unwrap_or(0));
            let kind = match frame.device_function {
              Some(0x03) => "Hold",
              Some(0x04) => "Input",
              _ => "Register",
            };
            md.push_str(&format!(
              "\n<details>\n<summary>Decoded {kind} Registers ({start}..{})</summary>\n\n",
              start + regs.len()
            ));
            md.push_str("| Register | Decimal | Hex |\n");
            md.push_str("| :--- | :--- | :--- |\n");
            for (offset, &val) in regs.iter().enumerate() {
              md.push_str(&format!(
                "| {} | {} | `0x{:04X}` |\n",
                start + offset,
                val,
                val
              ));
            }
            md.push_str("\n</details>\n\n");
          }
        }
      }
      md.push('\n');
    }

    md.push_str(
      "<details>\n<summary>Full Timestamped Log & Structured JSON (Redacted)</summary>\n\n",
    );
    md.push_str("```text\n");
    for entry in &self.outcome.logs {
      md.push_str(&format!(
        "[{}] [{}] [{}] {}\n",
        entry.timestamp_utc, entry.stage, entry.level, entry.message
      ));
    }
    md.push_str("```\n\n");
    if let Ok(json) = self.to_redacted_json(redactor) {
      md.push_str("```json\n");
      md.push_str(&json);
      md.push_str("\n```\n");
    }
    md.push_str("\n</details>\n");

    redactor.scrub_text(&md)
  }
}

/// Build a pre-filled GitHub new-issue URL. If the full Markdown body would exceed safe
/// browser URL length limits, fall back to a concise summary instructing the user to attach
/// the saved report file.
pub fn build_github_issue_url(
  repo: &str,
  title: &str,
  markdown_body: &str,
  saved_filename: &str,
) -> (String, bool) {
  let encoded_title = urlencoding::encode(title);
  let encoded_body = urlencoding::encode(markdown_body);
  if encoded_body.len() <= MAX_URL_BODY_ENCODED_LEN {
    let url =
      format!("https://github.com/{repo}/issues/new?title={encoded_title}&body={encoded_body}");
    (url, false)
  } else {
    let summary_prefix = markdown_body.split("<details>").next().unwrap_or("").trim();
    let compact_body = format!(
      "{summary_prefix}\n\n\
       > **Note:** Full timestamped log & JSON exceeded browser URL length limit.\n\
       > Please drag-and-drop or paste `{saved_filename}` below.\n"
    );
    let encoded_compact = urlencoding::encode(&compact_body);
    let final_encoded =
      if !summary_prefix.is_empty() && encoded_compact.len() <= MAX_URL_BODY_ENCODED_LEN {
        encoded_compact.into_owned()
      } else {
        let short_body = format!(
          "Please paste the contents of `{saved_filename}` (or drag and drop the file) below.\n\n\
         <!-- Generated by luxproxy-diag; full report exceeded browser URL length limit -->\n"
        );
        urlencoding::encode(&short_body).into_owned()
      };
    let url =
      format!("https://github.com/{repo}/issues/new?title={encoded_title}&body={final_encoded}");
    (url, true)
  }
}

pub fn is_gh_cli_ready() -> bool {
  Command::new("gh")
    .args(["auth", "status"])
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

pub fn submit_via_gh_cli(repo: &str, title: &str, body_file: &Path) -> Result<String, String> {
  let output = Command::new("gh")
    .args([
      "issue",
      "create",
      "--repo",
      repo,
      "--title",
      title,
      "--body-file",
      body_file.to_str().unwrap_or("report.md"),
    ])
    .output()
    .map_err(|e| format!("failed to run `gh`: {e}"))?;

  if output.status.success() {
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
  } else {
    Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
  }
}

pub fn open_url_in_browser(url: &str) -> Result<(), String> {
  #[cfg(target_os = "macos")]
  let status = Command::new("open").arg(url).status();
  #[cfg(target_os = "windows")]
  let status = Command::new("cmd").args(["/C", "start", "", url]).status();
  #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
  let status = Command::new("xdg-open").arg(url).status();

  match status {
    Ok(s) if s.success() => Ok(()),
    Ok(s) => Err(format!("browser launcher exited with status {s}")),
    Err(e) => Err(format!("could not launch browser: {e}")),
  }
}

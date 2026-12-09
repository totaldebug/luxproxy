use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use chrono::Utc;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use serde::{Deserialize, Serialize};

use crate::protocol::{
  build_read_registers_frame, parse_dataframe, DetectedInverterInfo, ParsedDataFrame,
  DEVICE_FUNC_READ_HOLD, DEVICE_FUNC_READ_INPUT,
};
use crate::psk::{PskCredentials, PskSource};
use crate::redact::Redactor;

pub const DEFAULT_CIPHER_CANDIDATES: &[&str] = &[
  "DHE-PSK-AES128-GCM-SHA256:@SECLEVEL=0",
  "DHE-PSK-AES256-GCM-SHA384:@SECLEVEL=0",
  "PSK-AES128-GCM-SHA256:@SECLEVEL=0",
  "PSK-AES256-GCM-SHA384:@SECLEVEL=0",
  "PSK-AES128-CBC-SHA256:@SECLEVEL=0",
  "PSK-AES256-CBC-SHA384:@SECLEVEL=0",
  "PSK-AES128-CBC-SHA:@SECLEVEL=0",
  "PSK-AES256-CBC-SHA:@SECLEVEL=0",
  "PSK:@SECLEVEL=0",
];

#[derive(Debug, Clone)]
pub struct ProbeConfig {
  pub host: String,
  pub port: u16,
  pub dongle_serial: String,
  pub inverter_serial: String,
  pub psk: Option<PskCredentials>,
  pub preferred_cipher: Option<String>,
  pub connect_timeout: Duration,
  pub read_timeout: Duration,
  pub idle_test_duration: Duration,
  pub skip_idle_test: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
  pub timestamp_utc: String,
  pub stage: String,
  pub level: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpProbeResult {
  pub reachable: bool,
  pub latency_ms: Option<u64>,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlainProtocolProbeResult {
  pub attempted: bool,
  pub received_bytes: usize,
  pub valid_dataframe: bool,
  pub parsed_frame: Option<RedactedFrameSummary>,
  pub response_hex_redacted: Option<String>,
  pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedFrameSummary {
  pub protocol_version: u16,
  pub frame_length: u16,
  pub tcp_function: u8,
  pub tcp_function_name: String,
  pub dongle_serial_redacted: String,
  pub inverter_serial_redacted: Option<String>,
  pub device_function: Option<u8>,
  pub start_register: Option<u16>,
  pub register_byte_count: Option<u8>,
  pub registers: Option<Vec<u16>>,
  pub crc_valid: Option<bool>,
  pub detected_inverter: Option<DetectedInverterInfo>,
}

impl RedactedFrameSummary {
  fn from_parsed(frame: &ParsedDataFrame, redactor: &mut Redactor) -> Self {
    redactor.add_serial(&frame.dongle_serial_raw);
    if let Some(inv) = &frame.inverter_serial_raw {
      redactor.add_serial(inv);
    }
    Self {
      protocol_version: frame.protocol_version,
      frame_length: frame.frame_length,
      tcp_function: frame.tcp_function,
      tcp_function_name: frame.tcp_function_name.clone(),
      dongle_serial_redacted: Redactor::redact_serial(&frame.dongle_serial_raw),
      inverter_serial_redacted: frame
        .inverter_serial_raw
        .as_deref()
        .map(Redactor::redact_serial),
      device_function: frame.device_function,
      start_register: frame.start_register,
      register_byte_count: frame.register_byte_count,
      registers: frame.registers.clone(),
      crc_valid: frame.crc_valid,
      detected_inverter: frame.detected_inverter.clone(),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherAttempt {
  pub cipher_list: String,
  pub tls_version_requested: String,
  pub succeeded: bool,
  pub negotiated_tls_version: Option<String>,
  pub negotiated_cipher: Option<String>,
  pub handshake_ms: Option<u64>,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsPskProbeResult {
  pub psk_configured: bool,
  pub psk_source: PskSource,
  pub psk_byte_length: Option<usize>,
  pub handshake_succeeded: bool,
  pub negotiated_tls_version: Option<String>,
  pub negotiated_cipher: Option<String>,
  pub psk_identity_hint_received: Option<String>,
  pub attempts: Vec<CipherAttempt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InnerFrameExchange {
  pub label: String,
  pub sent_bytes: usize,
  pub received_bytes: usize,
  pub round_trip_ms: Option<u64>,
  pub valid_dataframe: bool,
  pub parsed_frame: Option<RedactedFrameSummary>,
  pub request_hex_redacted: String,
  pub response_hex_redacted: Option<String>,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StabilityProbeResult {
  pub attempted: bool,
  pub idle_seconds: u64,
  pub stayed_alive_after_idle: bool,
  pub post_idle_read_succeeded: bool,
  pub reconnect_succeeded: bool,
  pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DongleHttpInfo {
  pub http_reachable: bool,
  pub auth_required: bool,
  pub server_header: Option<String>,
  pub auth_realm: Option<String>,
  pub module_name: Option<String>,
  pub sdk_version: Option<String>,
  pub software_version: Option<String>,
  pub web_version: Option<String>,
  pub notes: String,
}

impl DongleHttpInfo {
  pub fn summary_string(&self) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(m) = &self.module_name {
      parts.push(m.clone());
    }
    if let Some(sw) = &self.software_version {
      parts.push(format!("SW {sw}"));
    }
    if let Some(sdk) = &self.sdk_version {
      parts.push(format!("SDK {sdk}"));
    }
    if let Some(web) = &self.web_version {
      parts.push(format!("Web {web}"));
    }
    if parts.is_empty() {
      None
    } else {
      Some(parts.join(" / "))
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticOutcome {
  pub tcp: TcpProbeResult,
  pub dongle_http: Option<DongleHttpInfo>,
  pub plain_protocol: PlainProtocolProbeResult,
  pub tls_psk: TlsPskProbeResult,
  pub inner_exchanges: Vec<InnerFrameExchange>,
  pub stability: StabilityProbeResult,
  pub proxy_feasible: String,
  pub logs: Vec<LogEntry>,
}

impl DiagnosticOutcome {
  /// Return the first auto-detected inverter model & firmware info parsed from
  /// either the TLS-PSK hold-register response or the plain-TCP hold-register response.
  pub fn detected_inverter(&self) -> Option<&DetectedInverterInfo> {
    self
      .inner_exchanges
      .iter()
      .filter_map(|e| e.parsed_frame.as_ref())
      .find_map(|f| f.detected_inverter.as_ref())
      .or_else(|| {
        self
          .plain_protocol
          .parsed_frame
          .as_ref()
          .and_then(|f| f.detected_inverter.as_ref())
      })
  }
}

struct Logger<'a> {
  entries: Vec<LogEntry>,
  on_event: &'a mut dyn FnMut(&LogEntry),
}

impl<'a> Logger<'a> {
  fn new(on_event: &'a mut dyn FnMut(&LogEntry)) -> Self {
    Self {
      entries: Vec::new(),
      on_event,
    }
  }

  fn log(&mut self, stage: &str, level: &str, message: impl Into<String>) {
    let entry = LogEntry {
      timestamp_utc: Utc::now().to_rfc3339(),
      stage: stage.to_string(),
      level: level.to_string(),
      message: message.into(),
    };
    (self.on_event)(&entry);
    self.entries.push(entry);
  }
}

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<(TcpStream, u64), String> {
  let addr_str = format!("{host}:{port}");
  let addrs: Vec<_> = addr_str
    .to_socket_addrs()
    .map_err(|e| format!("could not resolve '{addr_str}': {e}"))?
    .collect();
  if addrs.is_empty() {
    return Err(format!("no socket addresses resolved for '{addr_str}'"));
  }
  let start = Instant::now();
  let mut last_err = None;
  for addr in addrs {
    match TcpStream::connect_timeout(&addr, timeout) {
      Ok(stream) => {
        let elapsed = start.elapsed().as_millis() as u64;
        return Ok((stream, elapsed));
      }
      Err(e) => last_err = Some(e),
    }
  }
  Err(format!(
    "TCP connection failed: {}",
    last_err
      .map(|e| e.to_string())
      .unwrap_or_else(|| "unknown error".to_string())
  ))
}

type HintSlot = std::sync::Arc<std::sync::Mutex<Option<String>>>;

fn build_tls_psk_connector(
  creds: &PskCredentials,
  cipher_list: &str,
) -> Result<(SslConnector, HintSlot), String> {
  let mut builder = SslConnector::builder(SslMethod::tls_client())
    .map_err(|e| format!("failed to create OpenSSL connector: {e}"))?;
  builder
    .set_min_proto_version(Some(SslVersion::TLS1_2))
    .map_err(|e| format!("failed to set min TLS version: {e}"))?;
  builder
    .set_max_proto_version(Some(SslVersion::TLS1_2))
    .map_err(|e| format!("failed to set max TLS version: {e}"))?;
  builder
    .set_cipher_list(cipher_list)
    .map_err(|e| format!("OpenSSL rejected cipher list '{cipher_list}': {e}"))?;

  let identity = creds.identity.clone();
  let key_bytes = creds.key_bytes.clone();
  let captured_hint: std::sync::Arc<std::sync::Mutex<Option<String>>> =
    std::sync::Arc::new(std::sync::Mutex::new(None));
  let hint_slot = std::sync::Arc::clone(&captured_hint);

  builder.set_psk_client_callback(move |_ssl, hint, identity_buf, psk_buf| {
    if let Some(h) = hint {
      if let Ok(mut guard) = hint_slot.lock() {
        *guard = Some(String::from_utf8_lossy(h).to_string());
      }
    }

    let id_bytes = identity.as_bytes();
    if id_bytes.len() + 1 > identity_buf.len() {
      return Ok(0);
    }
    identity_buf[..id_bytes.len()].copy_from_slice(id_bytes);
    identity_buf[id_bytes.len()] = 0;

    if key_bytes.len() > psk_buf.len() {
      return Ok(0);
    }
    psk_buf[..key_bytes.len()].copy_from_slice(&key_bytes);
    Ok(key_bytes.len())
  });

  Ok((builder.build(), captured_hint))
}

fn exchange_dataframe<S: Read + Write>(
  stream: &mut S,
  label: &str,
  request: &[u8],
  redactor: &mut Redactor,
) -> InnerFrameExchange {
  let request_hex = redactor.redact_bytes_to_hex(request);
  let start = Instant::now();
  if let Err(e) = stream.write_all(request) {
    return InnerFrameExchange {
      label: label.to_string(),
      sent_bytes: request.len(),
      received_bytes: 0,
      round_trip_ms: None,
      valid_dataframe: false,
      parsed_frame: None,
      request_hex_redacted: request_hex,
      response_hex_redacted: None,
      error: Some(format!("write failed: {e}")),
    };
  }
  let _ = stream.flush();

  let mut buf = [0u8; 1024];
  match stream.read(&mut buf) {
    Ok(0) => InnerFrameExchange {
      label: label.to_string(),
      sent_bytes: request.len(),
      received_bytes: 0,
      round_trip_ms: Some(start.elapsed().as_millis() as u64),
      valid_dataframe: false,
      parsed_frame: None,
      request_hex_redacted: request_hex,
      response_hex_redacted: None,
      error: Some("connection closed by dongle (EOF) without sending a reply".to_string()),
    },
    Ok(n) => {
      let elapsed = start.elapsed().as_millis() as u64;
      let raw = &buf[..n];
      let (valid, parsed, parse_err) = match parse_dataframe(raw) {
        Ok(frame) => {
          let summary = RedactedFrameSummary::from_parsed(&frame, redactor);
          (true, Some(summary), None)
        }
        Err(e) => (false, None, Some(e)),
      };
      let response_hex = redactor.redact_bytes_to_hex(raw);
      InnerFrameExchange {
        label: label.to_string(),
        sent_bytes: request.len(),
        received_bytes: n,
        round_trip_ms: Some(elapsed),
        valid_dataframe: valid,
        parsed_frame: parsed,
        request_hex_redacted: request_hex,
        response_hex_redacted: Some(response_hex),
        error: parse_err,
      }
    }
    Err(e) => InnerFrameExchange {
      label: label.to_string(),
      sent_bytes: request.len(),
      received_bytes: 0,
      round_trip_ms: Some(start.elapsed().as_millis() as u64),
      valid_dataframe: false,
      parsed_frame: None,
      request_hex_redacted: request_hex,
      response_hex_redacted: None,
      error: Some(format!("read failed: {e}")),
    },
  }
}

/// Strip HTML tags into newline-separated tokens so label/value pairs can be extracted
/// from either HTML tables or plain text.
fn strip_html_to_tokens(body: &str) -> Vec<String> {
  let mut tokens = Vec::new();
  let mut current = String::new();
  let mut in_tag = false;
  for ch in body.chars() {
    match ch {
      '<' => {
        if !current.trim().is_empty() {
          tokens.push(current.trim().to_string());
          current.clear();
        }
        in_tag = true;
      }
      '>' => {
        in_tag = false;
      }
      '\n' | '\r' if !in_tag => {
        if !current.trim().is_empty() {
          tokens.push(current.trim().to_string());
          current.clear();
        }
      }
      _ if !in_tag => current.push(ch),
      _ => {}
    }
  }
  if !current.trim().is_empty() {
    tokens.push(current.trim().to_string());
  }
  tokens
}

fn find_label_value(tokens: &[String], labels: &[&str]) -> Option<String> {
  for (i, tok) in tokens.iter().enumerate() {
    let lower = tok.to_ascii_lowercase();
    for &label in labels {
      // Case 1: "Label: Value" in a single token
      if let Some(rest) = lower.strip_prefix(label) {
        let rest_orig = &tok[label.len()..];
        let cleaned = rest_orig.trim_start_matches([':', '=', ' ', '\t']).trim();
        if !cleaned.is_empty() && !rest.starts_with(char::is_alphanumeric) {
          return Some(cleaned.to_string());
        }
      }
      // Case 2: label in token i, value in token i + 1 (e.g. HTML <td>Label</td><td>Value</td>)
      let trimmed_label = lower.trim_end_matches([':', ' ']);
      if trimmed_label == label {
        if let Some(next) = tokens.get(i + 1) {
          let val = next.trim();
          if !val.is_empty() && val.len() <= 80 {
            return Some(val.to_string());
          }
        }
      }
    }
  }
  None
}

/// Parse dongle hardware/firmware metadata from a dongle HTTP response body.
pub fn parse_dongle_http_body(body: &str) -> DongleHttpInfo {
  let tokens = strip_html_to_tokens(body);
  let module_name = find_label_value(&tokens, &["module name", "module_name", "module"]);
  let sdk_version = find_label_value(&tokens, &["sdk version", "sdk_version", "sdk"]);
  let software_version = find_label_value(
    &tokens,
    &[
      "software version",
      "firmware version",
      "sw version",
      "fw version",
    ],
  );
  let web_version = find_label_value(&tokens, &["web version", "web_version"]);

  let notes = if module_name.is_some()
    || sdk_version.is_some()
    || software_version.is_some()
    || web_version.is_some()
  {
    "Parsed dongle metadata from HTTP web interface.".to_string()
  } else {
    "HTTP port 80 responded, but no recognised dongle version fields were found.".to_string()
  };

  DongleHttpInfo {
    http_reachable: true,
    auth_required: false,
    server_header: None,
    auth_realm: None,
    module_name,
    sdk_version,
    software_version,
    web_version,
    notes,
  }
}

fn base64_encode(input: &[u8]) -> String {
  const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
  for chunk in input.chunks(3) {
    let b0 = chunk[0];
    let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
    let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
    out.push(TABLE[(b0 >> 2) as usize] as char);
    out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
    if chunk.len() > 1 {
      out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
    } else {
      out.push('=');
    }
    if chunk.len() > 2 {
      out.push(TABLE[(b2 & 0x3F) as usize] as char);
    } else {
      out.push('=');
    }
  }
  out
}

fn extract_http_header(headers: &str, name_lower: &str) -> Option<String> {
  for line in headers.lines().skip(1) {
    if let Some((k, v)) = line.split_once(':') {
      if k.trim().eq_ignore_ascii_case(name_lower) {
        return Some(v.trim().to_string());
      }
    }
  }
  None
}

fn extract_realm(www_auth: &str) -> Option<String> {
  let lower = www_auth.to_ascii_lowercase();
  let idx = lower.find("realm=")?;
  let rest = www_auth[idx + 6..].trim();
  if let Some(stripped) = rest.strip_prefix('"') {
    stripped.split('"').next().map(|s| s.to_string())
  } else {
    rest.split([',', ' ']).next().map(|s| s.to_string())
  }
}

fn http_get_text(
  host: &str,
  path: &str,
  timeout: Duration,
  basic_auth: Option<(&str, &str)>,
) -> Result<(u16, Option<String>, Option<String>, String), String> {
  let (mut stream, _) = connect_tcp(host, 80, timeout)?;
  let _ = stream.set_read_timeout(Some(timeout));
  let _ = stream.set_write_timeout(Some(timeout));
  let auth_header = match basic_auth {
    Some((user, pass)) => {
      let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
      format!("Authorization: Basic {encoded}\r\n")
    }
    None => String::new(),
  };
  let req =
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth_header}Connection: close\r\n\r\n");
  stream
    .write_all(req.as_bytes())
    .map_err(|e| format!("HTTP write failed: {e}"))?;
  let _ = stream.flush();

  let mut resp = Vec::new();
  let mut chunk = [0u8; 2048];
  while resp.len() < 32_768 {
    match stream.read(&mut chunk) {
      Ok(0) => break,
      Ok(n) => resp.extend_from_slice(&chunk[..n]),
      Err(_) => break,
    }
  }
  let text = String::from_utf8_lossy(&resp).to_string();
  let (headers, body) = text
    .split_once("\r\n\r\n")
    .map(|(h, b)| (h, b.to_string()))
    .unwrap_or((text.as_str(), String::new()));
  let status_code = headers
    .lines()
    .next()
    .and_then(|line| line.split_whitespace().nth(1))
    .and_then(|code| code.parse::<u16>().ok())
    .unwrap_or(0);
  let server_header = extract_http_header(headers, "server");
  let auth_realm = extract_http_header(headers, "www-authenticate").and_then(|v| extract_realm(&v));
  Ok((status_code, server_header, auth_realm, body))
}

/// Probe the dongle's HTTP web interface on port 80 (HTTP/1.1) with optional Basic Auth.
pub fn probe_dongle_http(host: &str, basic_auth: Option<(&str, &str)>) -> DongleHttpInfo {
  let timeout = Duration::from_secs(2);
  let paths = ["/", "/status.html", "/sysinfo.html", "/system.html"];
  let mut saw_reachable = false;
  let mut saw_auth = false;
  let mut last_server = None;
  let mut last_realm = None;

  for path in paths {
    match http_get_text(host, path, timeout, basic_auth) {
      Ok((status, server, realm, body)) => {
        saw_reachable = true;
        if server.is_some() {
          last_server = server;
        }
        if realm.is_some() {
          last_realm = realm;
        }
        if status == 401 || status == 403 {
          saw_auth = true;
          continue;
        }
        if (200..300).contains(&status) {
          let mut parsed = parse_dongle_http_body(&body);
          parsed.server_header = last_server.clone();
          parsed.auth_realm = last_realm.clone();
          if parsed.summary_string().is_some() {
            return parsed;
          }
        }
      }
      Err(_) if !saw_reachable => {
        return DongleHttpInfo {
          http_reachable: false,
          auth_required: false,
          server_header: None,
          auth_realm: None,
          module_name: None,
          sdk_version: None,
          software_version: None,
          web_version: None,
          notes: "Dongle HTTP web interface (port 80) not reachable.".to_string(),
        };
      }
      Err(_) => continue,
    }
  }

  let realm_note = last_realm
    .as_deref()
    .map(|r| format!(" (realm=\"{r}\")"))
    .unwrap_or_default();
  DongleHttpInfo {
    http_reachable: saw_reachable,
    auth_required: saw_auth,
    server_header: last_server,
    auth_realm: last_realm,
    module_name: None,
    sdk_version: None,
    software_version: None,
    web_version: None,
    notes: if saw_auth {
      format!("Dongle HTTP web interface (port 80) requires login (HTTP 401/403){realm_note}.")
    } else {
      "Dongle HTTP web interface (port 80) responded, but version fields were not found."
        .to_string()
    },
  }
}

/// Run the full multi-stage diagnostic sequence against the target dongle.
pub fn run_diagnostics<F>(
  config: &ProbeConfig,
  redactor: &mut Redactor,
  mut on_event: F,
) -> DiagnosticOutcome
where
  F: FnMut(&LogEntry),
{
  let mut logger = Logger::new(&mut on_event);

  // Register sensitive values up front so every log & dump stays clean.
  redactor.add_ip(&config.host);
  redactor.add_serial(&config.dongle_serial);
  redactor.add_serial(&config.inverter_serial);
  if let Some(psk) = &config.psk {
    redactor.add_secret_text(&psk.identity);
    redactor.add_secret_bytes(&psk.key_bytes);
  }

  // Stage 1: TCP reachability
  logger.log(
    "TCP",
    "INFO",
    format!(
      "Testing basic network connection to {} port {}...",
      Redactor::redact_ip(&config.host),
      config.port
    ),
  );
  let tcp = match connect_tcp(&config.host, config.port, config.connect_timeout) {
    Ok((stream, latency_ms)) => {
      drop(stream);
      logger.log(
        "TCP",
        "OK",
        format!("TCP port {} is reachable ({latency_ms} ms).", config.port),
      );
      TcpProbeResult {
        reachable: true,
        latency_ms: Some(latency_ms),
        error: None,
      }
    }
    Err(err) => {
      logger.log("TCP", "FAIL", format!("Could not reach dongle: {err}"));
      return DiagnosticOutcome {
        tcp: TcpProbeResult {
          reachable: false,
          latency_ms: None,
          error: Some(err),
        },
        dongle_http: None,
        plain_protocol: PlainProtocolProbeResult {
          attempted: false,
          received_bytes: 0,
          valid_dataframe: false,
          parsed_frame: None,
          response_hex_redacted: None,
          notes: "Skipped because TCP port was not reachable.".to_string(),
        },
        tls_psk: TlsPskProbeResult {
          psk_configured: config.psk.is_some(),
          psk_source: config
            .psk
            .as_ref()
            .map(|p| p.source.clone())
            .unwrap_or(PskSource::None),
          psk_byte_length: config.psk.as_ref().map(|p| p.key_bytes.len()),
          handshake_succeeded: false,
          negotiated_tls_version: None,
          negotiated_cipher: None,
          psk_identity_hint_received: None,
          attempts: Vec::new(),
        },
        inner_exchanges: Vec::new(),
        stability: StabilityProbeResult {
          attempted: false,
          idle_seconds: 0,
          stayed_alive_after_idle: false,
          post_idle_read_succeeded: false,
          reconnect_succeeded: false,
          notes: "Skipped because TCP port was not reachable.".to_string(),
        },
        proxy_feasible: "NO_TCP_REACHABILITY".to_string(),
        logs: logger.entries,
      };
    }
  };

  // Optional read-only HTTP check on port 80 for dongle module/firmware metadata
  let dongle_http = if config.host == "127.0.0.1" || config.host == "::1" {
    None
  } else {
    logger.log(
      "DONGLE",
      "INFO",
      "Checking dongle web interface (port 80) for module and firmware version...",
    );
    let info = probe_dongle_http(&config.host, None);
    if let Some(summary) = info.summary_string() {
      logger.log("DONGLE", "OK", format!("Detected dongle info: {summary}."));
    } else {
      logger.log("DONGLE", "INFO", info.notes.clone());
    }
    Some(info)
  };

  // Stage 2: Plain-TCP LuxPower DataFrame check
  logger.log(
    "PLAIN",
    "INFO",
    "Checking whether the dongle responds to unencrypted (plain TCP) LuxPower frames...",
  );
  let plain_req = build_read_registers_frame(
    2,
    &config.dongle_serial,
    &config.inverter_serial,
    DEVICE_FUNC_READ_HOLD,
    0,
    40,
  );
  let mut plain_exchanges = Vec::new();
  let plain_protocol = match connect_tcp(&config.host, config.port, config.connect_timeout) {
    Ok((mut stream, _)) => {
      let _ = stream.set_read_timeout(Some(config.read_timeout));
      let _ = stream.set_write_timeout(Some(config.read_timeout));
      let ex = exchange_dataframe(&mut stream, "plain_read_hold_0_40", &plain_req, redactor);
      if ex.valid_dataframe {
        logger.log(
          "PLAIN",
          "OK",
          "Dongle replied with a valid unencrypted LuxPower DataFrame (this dongle may not require TLS-PSK).",
        );
        let parsed_clone = ex.parsed_frame.clone();
        let resp_hex_clone = ex.response_hex_redacted.clone();
        let recv_bytes = ex.received_bytes;
        plain_exchanges.push(ex);

        let plain_input_req = build_read_registers_frame(
          2,
          &config.dongle_serial,
          &config.inverter_serial,
          DEVICE_FUNC_READ_INPUT,
          0,
          40,
        );
        let input_ex = exchange_dataframe(
          &mut stream,
          "plain_read_input_0_40",
          &plain_input_req,
          redactor,
        );
        if input_ex.valid_dataframe {
          logger.log(
            "PLAIN",
            "OK",
            format!(
              "Plain Read Input Registers succeeded ({} bytes, {} ms).",
              input_ex.received_bytes,
              input_ex.round_trip_ms.unwrap_or(0)
            ),
          );
        }
        plain_exchanges.push(input_ex);

        PlainProtocolProbeResult {
          attempted: true,
          received_bytes: recv_bytes,
          valid_dataframe: true,
          parsed_frame: parsed_clone,
          response_hex_redacted: resp_hex_clone,
          notes: "Dongle answered in plain TCP without encryption.".to_string(),
        }
      } else {
        let note = ex
          .error
          .unwrap_or_else(|| "No valid plain DataFrame received.".to_string());
        logger.log(
          "PLAIN",
          "INFO",
          format!("No plain-TCP DataFrame response ({note}) - expected for encrypted dongles."),
        );
        PlainProtocolProbeResult {
          attempted: true,
          received_bytes: ex.received_bytes,
          valid_dataframe: false,
          parsed_frame: None,
          response_hex_redacted: ex.response_hex_redacted,
          notes: note,
        }
      }
    }
    Err(err) => {
      logger.log(
        "PLAIN",
        "WARN",
        format!("Second TCP connect for plain check failed: {err}"),
      );
      PlainProtocolProbeResult {
        attempted: true,
        received_bytes: 0,
        valid_dataframe: false,
        parsed_frame: None,
        response_hex_redacted: None,
        notes: err,
      }
    }
  };

  if plain_protocol.valid_dataframe {
    logger.log(
      "TLS-PSK",
      "OK",
      "Skipping TLS-PSK handshake because this dongle already speaks plain TCP (no proxy needed).",
    );
    return DiagnosticOutcome {
      tcp,
      dongle_http,
      plain_protocol,
      tls_psk: TlsPskProbeResult {
        psk_configured: config.psk.is_some(),
        psk_source: config
          .psk
          .as_ref()
          .map(|p| p.source.clone())
          .unwrap_or(PskSource::None),
        psk_byte_length: config.psk.as_ref().map(|p| p.key_bytes.len()),
        handshake_succeeded: false,
        negotiated_tls_version: None,
        negotiated_cipher: None,
        psk_identity_hint_received: None,
        attempts: Vec::new(),
      },
      inner_exchanges: plain_exchanges,
      stability: StabilityProbeResult {
        attempted: false,
        idle_seconds: 0,
        stayed_alive_after_idle: false,
        post_idle_read_succeeded: false,
        reconnect_succeeded: false,
        notes: "Skipped because dongle is unencrypted and works directly over plain TCP."
          .to_string(),
      },
      proxy_feasible: "UNENCRYPTED_NO_PROXY_NEEDED".to_string(),
      logs: logger.entries,
    };
  }

  // Stage 3: TLS-PSK Handshake Probe
  let Some(creds) = &config.psk else {
    logger.log(
      "TLS-PSK",
      "WARN",
      "No PSK credentials were provided; skipping TLS-PSK handshake probe.",
    );
    return DiagnosticOutcome {
      tcp,
      dongle_http,
      plain_protocol,
      tls_psk: TlsPskProbeResult {
        psk_configured: false,
        psk_source: PskSource::None,
        psk_byte_length: None,
        handshake_succeeded: false,
        negotiated_tls_version: None,
        negotiated_cipher: None,
        psk_identity_hint_received: None,
        attempts: Vec::new(),
      },
      inner_exchanges: plain_exchanges,
      stability: StabilityProbeResult {
        attempted: false,
        idle_seconds: 0,
        stayed_alive_after_idle: false,
        post_idle_read_succeeded: false,
        reconnect_succeeded: false,
        notes: "Skipped because no PSK credentials were provided.".to_string(),
      },
      proxy_feasible: "INCONCLUSIVE_NO_PSK".to_string(),
      logs: logger.entries,
    };
  };

  let mut cipher_candidates: Vec<String> = Vec::new();
  if let Some(pref) = &config.preferred_cipher {
    let trimmed = pref.trim();
    if !trimmed.is_empty() {
      cipher_candidates.push(trimmed.to_string());
      if !trimmed.contains("@SECLEVEL") {
        cipher_candidates.push(format!("{trimmed}:@SECLEVEL=0"));
      }
    }
  }
  for &c in DEFAULT_CIPHER_CANDIDATES {
    if !cipher_candidates.iter().any(|existing| existing == c) {
      cipher_candidates.push(c.to_string());
    }
  }

  logger.log(
    "TLS-PSK",
    "INFO",
    format!(
      "Attempting TLS 1.2 PSK handshake ({} byte PSK, up to {} cipher profile(s))...",
      creds.key_bytes.len(),
      cipher_candidates.len()
    ),
  );

  let mut attempts = Vec::new();
  let mut active_stream = None;
  let mut winning_cipher_list = None;
  let mut negotiated_version = None;
  let mut negotiated_cipher = None;
  let mut psk_hint = None;

  for cipher_list in &cipher_candidates {
    let (connector, hint_slot) = match build_tls_psk_connector(creds, cipher_list) {
      Ok(pair) => pair,
      Err(err) => {
        attempts.push(CipherAttempt {
          cipher_list: cipher_list.clone(),
          tls_version_requested: "TLSv1.2".to_string(),
          succeeded: false,
          negotiated_tls_version: None,
          negotiated_cipher: None,
          handshake_ms: None,
          error: Some(err),
        });
        continue;
      }
    };

    let tcp_stream = match connect_tcp(&config.host, config.port, config.connect_timeout) {
      Ok((s, _)) => s,
      Err(err) => {
        attempts.push(CipherAttempt {
          cipher_list: cipher_list.clone(),
          tls_version_requested: "TLSv1.2".to_string(),
          succeeded: false,
          negotiated_tls_version: None,
          negotiated_cipher: None,
          handshake_ms: None,
          error: Some(err),
        });
        continue;
      }
    };
    let _ = tcp_stream.set_read_timeout(Some(config.read_timeout));
    let _ = tcp_stream.set_write_timeout(Some(config.read_timeout));

    let hs_start = Instant::now();
    // Disable SNI/hostname verification since we are connecting to a LAN IP with TLS-PSK.
    let cfg = match connector.configure() {
      Ok(mut c) => {
        c.set_verify_hostname(false);
        c.set_use_server_name_indication(false);
        c
      }
      Err(e) => {
        attempts.push(CipherAttempt {
          cipher_list: cipher_list.clone(),
          tls_version_requested: "TLSv1.2".to_string(),
          succeeded: false,
          negotiated_tls_version: None,
          negotiated_cipher: None,
          handshake_ms: None,
          error: Some(format!("SSL configure error: {e}")),
        });
        continue;
      }
    };

    match cfg.connect(&config.host, tcp_stream) {
      Ok(ssl_stream) => {
        let hs_ms = hs_start.elapsed().as_millis() as u64;
        let ver = ssl_stream.ssl().version_str().to_string();
        let cip = ssl_stream
          .ssl()
          .current_cipher()
          .map(|c| c.name().to_string());
        if let Ok(guard) = hint_slot.lock() {
          if let Some(h) = guard.as_ref() {
            psk_hint = Some(h.clone());
          }
        }
        logger.log(
          "TLS-PSK",
          "OK",
          format!(
            "TLS-PSK handshake SUCCEEDED in {hs_ms} ms! Negotiated {ver} / {}.",
            cip.as_deref().unwrap_or("unknown")
          ),
        );
        attempts.push(CipherAttempt {
          cipher_list: cipher_list.clone(),
          tls_version_requested: "TLSv1.2".to_string(),
          succeeded: true,
          negotiated_tls_version: Some(ver.clone()),
          negotiated_cipher: cip.clone(),
          handshake_ms: Some(hs_ms),
          error: None,
        });
        negotiated_version = Some(ver);
        negotiated_cipher = cip;
        winning_cipher_list = Some(cipher_list.clone());
        active_stream = Some(ssl_stream);
        break;
      }
      Err(err) => {
        let hs_ms = hs_start.elapsed().as_millis() as u64;
        let err_str = err.to_string();
        if let Ok(guard) = hint_slot.lock() {
          if let Some(h) = guard.as_ref() {
            psk_hint = Some(h.clone());
          }
        }
        logger.log(
          "TLS-PSK",
          "INFO",
          format!("Cipher profile '{cipher_list}' failed ({hs_ms} ms): {err_str}"),
        );
        attempts.push(CipherAttempt {
          cipher_list: cipher_list.clone(),
          tls_version_requested: "TLSv1.2".to_string(),
          succeeded: false,
          negotiated_tls_version: None,
          negotiated_cipher: None,
          handshake_ms: Some(hs_ms),
          error: Some(err_str),
        });
      }
    }
  }

  let tls_psk = TlsPskProbeResult {
    psk_configured: true,
    psk_source: creds.source.clone(),
    psk_byte_length: Some(creds.key_bytes.len()),
    handshake_succeeded: active_stream.is_some(),
    negotiated_tls_version: negotiated_version,
    negotiated_cipher,
    psk_identity_hint_received: psk_hint,
    attempts,
  };

  let Some(mut ssl_stream) = active_stream else {
    logger.log(
      "TLS-PSK",
      "FAIL",
      "All TLS-PSK handshake attempts failed. Check the report for exact OpenSSL alerts.",
    );
    return DiagnosticOutcome {
      tcp,
      dongle_http,
      plain_protocol,
      tls_psk,
      inner_exchanges: Vec::new(),
      stability: StabilityProbeResult {
        attempted: false,
        idle_seconds: 0,
        stayed_alive_after_idle: false,
        post_idle_read_succeeded: false,
        reconnect_succeeded: false,
        notes: "Skipped because TLS-PSK handshake failed.".to_string(),
      },
      proxy_feasible: "TLS_PSK_HANDSHAKE_FAILED".to_string(),
      logs: logger.entries,
    };
  };

  // Stage 4: Inner LuxPower DataFrame probes over the live TLS-PSK tunnel
  logger.log(
    "DATAFRAME",
    "INFO",
    "Sending read-only LuxPower DataFrame probes (Hold Registers 0..40 and Input Registers 0..40) over TLS-PSK...",
  );
  let mut inner_exchanges = Vec::new();

  let hold_req = build_read_registers_frame(
    2,
    &config.dongle_serial,
    &config.inverter_serial,
    DEVICE_FUNC_READ_HOLD,
    0,
    40,
  );
  let hold_ex = exchange_dataframe(&mut ssl_stream, "tls_read_hold_0_40", &hold_req, redactor);
  if hold_ex.valid_dataframe {
    logger.log(
      "DATAFRAME",
      "OK",
      format!(
        "Read Hold Registers succeeded ({} bytes, {} ms, CRC valid: {:?}).",
        hold_ex.received_bytes,
        hold_ex.round_trip_ms.unwrap_or(0),
        hold_ex.parsed_frame.as_ref().and_then(|f| f.crc_valid)
      ),
    );
  } else {
    logger.log(
      "DATAFRAME",
      "WARN",
      format!(
        "Read Hold Registers did not return a valid DataFrame: {}",
        hold_ex.error.as_deref().unwrap_or("unknown error")
      ),
    );
  }
  inner_exchanges.push(hold_ex);

  let input_req = build_read_registers_frame(
    2,
    &config.dongle_serial,
    &config.inverter_serial,
    DEVICE_FUNC_READ_INPUT,
    0,
    40,
  );
  let input_ex = exchange_dataframe(&mut ssl_stream, "tls_read_input_0_40", &input_req, redactor);
  if input_ex.valid_dataframe {
    logger.log(
      "DATAFRAME",
      "OK",
      format!(
        "Read Input Registers succeeded ({} bytes, {} ms, CRC valid: {:?}).",
        input_ex.received_bytes,
        input_ex.round_trip_ms.unwrap_or(0),
        input_ex.parsed_frame.as_ref().and_then(|f| f.crc_valid)
      ),
    );
  } else {
    logger.log(
      "DATAFRAME",
      "WARN",
      format!(
        "Read Input Registers did not return a valid DataFrame: {}",
        input_ex.error.as_deref().unwrap_or("unknown error")
      ),
    );
  }
  inner_exchanges.push(input_ex);

  // Stage 5: Idle persistence & reconnect test
  let stability = if config.skip_idle_test {
    logger.log(
      "STABILITY",
      "INFO",
      "Skipping idle/reconnect stability check (--skip-idle-test).",
    );
    StabilityProbeResult {
      attempted: false,
      idle_seconds: 0,
      stayed_alive_after_idle: false,
      post_idle_read_succeeded: false,
      reconnect_succeeded: false,
      notes: "Skipped by user flag.".to_string(),
    }
  } else {
    let idle_secs = config.idle_test_duration.as_secs();
    logger.log(
      "STABILITY",
      "INFO",
      format!("Keeping TLS-PSK connection open for {idle_secs}s to test idle persistence..."),
    );
    std::thread::sleep(config.idle_test_duration);

    let post_idle_ex = exchange_dataframe(
      &mut ssl_stream,
      "tls_post_idle_read_input",
      &input_req,
      redactor,
    );
    let post_idle_ok = post_idle_ex.valid_dataframe;
    let stayed_alive = post_idle_ex.received_bytes > 0;
    if post_idle_ok {
      logger.log(
        "STABILITY",
        "OK",
        format!("Session stayed alive after {idle_secs}s idle and answered a follow-up read."),
      );
    } else {
      logger.log(
        "STABILITY",
        "WARN",
        format!(
          "Post-idle read failed after {idle_secs}s: {}",
          post_idle_ex.error.as_deref().unwrap_or("unknown error")
        ),
      );
    }

    // Close and attempt an immediate TLS-PSK reconnect.
    let _ = ssl_stream.shutdown();
    drop(ssl_stream);

    logger.log(
      "STABILITY",
      "INFO",
      "Testing immediate TLS-PSK reconnect...",
    );
    let cipher_to_reuse = winning_cipher_list.as_deref().unwrap_or("PSK:@SECLEVEL=0");
    let reconnect_ok = match build_tls_psk_connector(creds, cipher_to_reuse) {
      Ok((connector, _)) => match connect_tcp(&config.host, config.port, config.connect_timeout) {
        Ok((tcp_s, _)) => {
          let _ = tcp_s.set_read_timeout(Some(config.read_timeout));
          let _ = tcp_s.set_write_timeout(Some(config.read_timeout));
          match connector.configure() {
            Ok(mut cfg) => {
              cfg.set_verify_hostname(false);
              cfg.set_use_server_name_indication(false);
              cfg.connect(&config.host, tcp_s).is_ok()
            }
            Err(_) => false,
          }
        }
        Err(_) => false,
      },
      Err(_) => false,
    };

    if reconnect_ok {
      logger.log("STABILITY", "OK", "Immediate TLS-PSK reconnect succeeded.");
    } else {
      logger.log(
        "STABILITY",
        "WARN",
        "Immediate TLS-PSK reconnect failed (dongle may enforce a cooldown between sessions).",
      );
    }

    StabilityProbeResult {
      attempted: true,
      idle_seconds: idle_secs,
      stayed_alive_after_idle: stayed_alive,
      post_idle_read_succeeded: post_idle_ok,
      reconnect_succeeded: reconnect_ok,
      notes: if post_idle_ok && reconnect_ok {
        "Persistent session and immediate reconnect both succeeded.".to_string()
      } else {
        "See logs for idle/reconnect behavior.".to_string()
      },
    }
  };

  let any_valid_df = inner_exchanges.iter().any(|e| e.valid_dataframe);
  let proxy_feasible = if tls_psk.handshake_succeeded && any_valid_df {
    "YES_VERIFIED".to_string()
  } else if tls_psk.handshake_succeeded {
    "PARTIAL_TLS_OK_NO_DATAFRAME".to_string()
  } else {
    "NO".to_string()
  };

  DiagnosticOutcome {
    tcp,
    dongle_http,
    plain_protocol,
    tls_psk,
    inner_exchanges,
    stability,
    proxy_feasible,
    logs: logger.entries,
  }
}

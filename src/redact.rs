use std::net::IpAddr;

/// Holds sensitive values observed during a diagnostic run so they can be scrubbed
/// from text, structured JSON, and raw packet hex dumps.
#[derive(Debug, Default, Clone)]
pub struct Redactor {
  serials: Vec<String>,
  secrets: Vec<String>,
  raw_secret_bytes: Vec<Vec<u8>>,
  ips: Vec<String>,
}

impl Redactor {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn add_serial(&mut self, serial: &str) {
    let trimmed = serial.trim();
    if trimmed.len() >= 4 && trimmed != "0000000000" {
      if !self.serials.iter().any(|s| s == trimmed) {
        self.serials.push(trimmed.to_string());
      }
      let bytes = trimmed.as_bytes().to_vec();
      if !self.raw_secret_bytes.iter().any(|b| b == &bytes) {
        self.raw_secret_bytes.push(bytes);
      }
    }
  }

  pub fn add_secret_text(&mut self, secret: &str) {
    let trimmed = secret.trim();
    if !trimmed.is_empty() && !self.secrets.iter().any(|s| s == trimmed) {
      self.secrets.push(trimmed.to_string());
    }
  }

  pub fn add_secret_bytes(&mut self, bytes: &[u8]) {
    if bytes.len() >= 4 {
      let hex_lower = hex::encode(bytes);
      let hex_upper = hex_lower.to_uppercase();
      self.add_secret_text(&hex_lower);
      self.add_secret_text(&hex_upper);
      if !self.raw_secret_bytes.iter().any(|b| b == bytes) {
        self.raw_secret_bytes.push(bytes.to_vec());
      }
    }
  }

  pub fn add_ip(&mut self, ip: &str) {
    let trimmed = ip.trim();
    if !trimmed.is_empty()
      && trimmed != "10.10.10.1"
      && trimmed != "127.0.0.1"
      && !self.ips.iter().any(|s| s == trimmed)
    {
      self.ips.push(trimmed.to_string());
    }
  }

  /// Redact a serial number while preserving its non-sensitive format (first 2 chars + length).
  pub fn redact_serial(serial: &str) -> String {
    let trimmed = serial.trim();
    if trimmed.is_empty() {
      return "<not provided>".to_string();
    }
    if trimmed == "0000000000" {
      return "0000000000 (broadcast)".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
      return format!("<REDACTED_SERIAL ({} chars)>", chars.len());
    }
    let prefix: String = chars[..2].iter().collect();
    let stars = "*".repeat(chars.len() - 2);
    format!("{prefix}{stars} ({} chars)", chars.len())
  }

  /// Redact an IP address while preserving whether it is the setup AP, loopback, or LAN.
  pub fn redact_ip(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed == "10.10.10.1" {
      return "10.10.10.1 (setup AP)".to_string();
    }
    if trimmed == "127.0.0.1" || trimmed == "::1" || trimmed == "localhost" {
      return format!("{trimmed} (loopback)");
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
      match ip {
        IpAddr::V4(v4) => {
          let octets = v4.octets();
          if v4.is_private() {
            format!("{}.{}.x.x (private LAN)", octets[0], octets[1])
          } else {
            "<REDACTED_PUBLIC_IPV4>".to_string()
          }
        }
        IpAddr::V6(_) => "<REDACTED_IPV6>".to_string(),
      }
    } else {
      "<REDACTED_HOST>".to_string()
    }
  }

  /// Format raw packet bytes as hex while masking any embedded serial number or secret byte
  /// sequences with `XX`.
  pub fn redact_bytes_to_hex(&self, bytes: &[u8]) -> String {
    let mut masked = vec![false; bytes.len()];
    for pattern in &self.raw_secret_bytes {
      if pattern.is_empty() || pattern.len() > bytes.len() {
        continue;
      }
      for start in 0..=bytes.len() - pattern.len() {
        if &bytes[start..start + pattern.len()] == pattern.as_slice() {
          for flag in &mut masked[start..start + pattern.len()] {
            *flag = true;
          }
        }
      }
    }

    let mut out = String::with_capacity(bytes.len() * 3);
    for (idx, &byte) in bytes.iter().enumerate() {
      if idx > 0 {
        out.push(' ');
      }
      if masked[idx] {
        out.push_str("XX");
      } else {
        out.push_str(&format!("{byte:02x}"));
      }
    }
    out
  }

  /// Defense-in-depth scrub across any free-form text or final report.
  pub fn scrub_text(&self, input: &str) -> String {
    let mut out = input.to_string();

    for secret in &self.secrets {
      if !secret.is_empty() {
        out = out.replace(secret, "<REDACTED_SECRET>");
      }
    }
    for serial in &self.serials {
      let replacement = Self::redact_serial(serial);
      out = out.replace(serial, &replacement);
      let upper = serial.to_uppercase();
      if upper != *serial {
        out = out.replace(&upper, &replacement);
      }
      let lower = serial.to_lowercase();
      if lower != *serial {
        out = out.replace(&lower, &replacement);
      }
    }
    for ip in &self.ips {
      let replacement = Self::redact_ip(ip);
      out = out.replace(ip, &replacement);
    }

    Self::redact_mac_addresses(&out)
  }

  /// Mask 6-byte MAC addresses (XX:XX:XX:XX:XX:XX) while keeping the 3-byte vendor OUI.
  pub fn redact_mac_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.len() < 17 {
      return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
      if i + 17 <= bytes.len() && Self::is_mac_at(bytes, i) {
        let sep = bytes[i + 2] as char;
        let oui = &input[i..i + 8];
        out.push_str(&format!("{oui}{sep}**{sep}**{sep}**"));
        i += 17;
      } else {
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
      }
    }
    out
  }

  fn is_mac_at(bytes: &[u8], start: usize) -> bool {
    let sep = bytes[start + 2];
    if sep != b':' && sep != b'-' {
      return false;
    }
    for group in 0..6 {
      let pos = start + group * 3;
      if !bytes[pos].is_ascii_hexdigit() || !bytes[pos + 1].is_ascii_hexdigit() {
        return false;
      }
      if group < 5 && bytes[pos + 2] != sep {
        return false;
      }
    }
    // Avoid matching inside a longer hex token
    if start > 0 && bytes[start - 1].is_ascii_hexdigit() {
      return false;
    }
    if start + 17 < bytes.len() && bytes[start + 17].is_ascii_hexdigit() {
      return false;
    }
    true
  }
}

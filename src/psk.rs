use hmac::{Hmac, Mac};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

/// Optional compile-time defaults injected by a maintainer at build time so no vendor
/// secrets are ever stored in source control.
pub const COMPILE_TIME_PSK_IDENTITY: Option<&str> = option_env!("LUXPROXY_DEFAULT_PSK_IDENTITY");
pub const COMPILE_TIME_SALT: Option<&str> = option_env!("LUXPROXY_DEFAULT_SALT");
pub const COMPILE_TIME_HASH_ALG: Option<&str> = option_env!("LUXPROXY_DEFAULT_HASH_ALG");
pub const COMPILE_TIME_CONCAT_ORDER: Option<&str> = option_env!("LUXPROXY_DEFAULT_CONCAT_ORDER");
pub const COMPILE_TIME_PSK_BYTES: Option<&str> = option_env!("LUXPROXY_DEFAULT_PSK_BYTES");
pub const COMPILE_TIME_CIPHER_SUITE: Option<&str> = option_env!("LUXPROXY_DEFAULT_CIPHER_SUITE");
pub const COMPILE_TIME_GITHUB_REPO: Option<&str> = option_env!("LUXPROXY_DEFAULT_GITHUB_REPO");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashAlgorithm {
  Sha256,
  Sha1,
  Md5,
  Sha512,
  HmacSha256,
}

impl HashAlgorithm {
  pub fn parse(s: &str) -> Result<Self, String> {
    match s.trim().to_ascii_lowercase().as_str() {
      "sha256" | "sha-256" => Ok(Self::Sha256),
      "sha1" | "sha-1" => Ok(Self::Sha1),
      "md5" => Ok(Self::Md5),
      "sha512" | "sha-512" => Ok(Self::Sha512),
      "hmac-sha256" | "hmac_sha256" | "hmacsha256" => Ok(Self::HmacSha256),
      other => Err(format!(
        "unsupported hash algorithm '{other}' (expected sha256, sha1, md5, sha512, or hmac-sha256)"
      )),
    }
  }

  pub fn as_str(&self) -> &'static str {
    match self {
      Self::Sha256 => "sha256",
      Self::Sha1 => "sha1",
      Self::Md5 => "md5",
      Self::Sha512 => "sha512",
      Self::HmacSha256 => "hmac-sha256",
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConcatOrder {
  SnThenSalt,
  SaltThenSn,
}

impl ConcatOrder {
  pub fn parse(s: &str) -> Result<Self, String> {
    match s.trim().to_ascii_lowercase().as_str() {
      "sn+salt" | "sn_then_salt" | "snthensalt" => Ok(Self::SnThenSalt),
      "salt+sn" | "salt_then_sn" | "saltthensn" => Ok(Self::SaltThenSn),
      other => Err(format!(
        "unsupported concat order '{other}' (expected sn+salt or salt+sn)"
      )),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PskSource {
  None,
  ManualHex,
  RuntimeDerived,
  CompileTimeDerived,
}

#[derive(Clone)]
pub struct PskCredentials {
  pub identity: String,
  pub key_bytes: Vec<u8>,
  pub source: PskSource,
}

impl std::fmt::Debug for PskCredentials {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PskCredentials")
      .field("identity", &"<REDACTED>")
      .field("key_len", &self.key_bytes.len())
      .field("source", &self.source)
      .finish()
  }
}

/// Derive per-dongle PSK bytes from the dongle serial number and salt using the chosen
/// hash algorithm and optional truncation length.
pub fn derive_psk(
  dongle_serial: &str,
  salt: &str,
  alg: HashAlgorithm,
  order: ConcatOrder,
  truncate_bytes: Option<usize>,
) -> Result<Vec<u8>, String> {
  let mut digest_bytes: Vec<u8> = match alg {
    HashAlgorithm::HmacSha256 => {
      type HmacSha256 = Hmac<Sha256>;
      let mut mac = HmacSha256::new_from_slice(salt.as_bytes())
        .map_err(|e| format!("failed to initialize HMAC-SHA256: {e}"))?;
      mac.update(dongle_serial.as_bytes());
      mac.finalize().into_bytes().to_vec()
    }
    _ => {
      let input = match order {
        ConcatOrder::SnThenSalt => format!("{dongle_serial}{salt}"),
        ConcatOrder::SaltThenSn => format!("{salt}{dongle_serial}"),
      };
      match alg {
        HashAlgorithm::Sha256 => Sha256::digest(input.as_bytes()).to_vec(),
        HashAlgorithm::Sha1 => Sha1::digest(input.as_bytes()).to_vec(),
        HashAlgorithm::Md5 => Md5::digest(input.as_bytes()).to_vec(),
        HashAlgorithm::Sha512 => Sha512::digest(input.as_bytes()).to_vec(),
        HashAlgorithm::HmacSha256 => unreachable!(),
      }
    }
  };

  if let Some(max_len) = truncate_bytes {
    if max_len == 0 || max_len > digest_bytes.len() {
      return Err(format!(
        "invalid PSK truncation length {max_len} (digest length is {} bytes)",
        digest_bytes.len()
      ));
    }
    digest_bytes.truncate(max_len);
  }

  Ok(digest_bytes)
}

/// Parse a user-supplied hex string (allowing optional 0x prefix, spaces, or colons).
pub fn parse_psk_hex(input: &str) -> Result<Vec<u8>, String> {
  let cleaned: String = input
    .trim()
    .trim_start_matches("0x")
    .trim_start_matches("0X")
    .chars()
    .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
    .collect();
  if cleaned.is_empty() {
    return Err("PSK hex cannot be empty".to_string());
  }
  hex::decode(&cleaned).map_err(|e| format!("invalid PSK hex string: {e}"))
}

fn non_empty(val: Option<&'static str>) -> Option<&'static str> {
  val.map(str::trim).filter(|s| !s.is_empty())
}

/// Try to derive PSK credentials using compile-time defaults if they were baked into this build.
pub fn try_compile_time_credentials(dongle_serial: &str) -> Result<Option<PskCredentials>, String> {
  let (Some(identity), Some(salt)) = (
    non_empty(COMPILE_TIME_PSK_IDENTITY),
    non_empty(COMPILE_TIME_SALT),
  ) else {
    return Ok(None);
  };
  let alg = HashAlgorithm::parse(non_empty(COMPILE_TIME_HASH_ALG).unwrap_or("sha256"))?;
  let order = ConcatOrder::parse(non_empty(COMPILE_TIME_CONCAT_ORDER).unwrap_or("sn+salt"))?;
  let truncate = match non_empty(COMPILE_TIME_PSK_BYTES) {
    Some(raw) => Some(
      raw
        .parse::<usize>()
        .map_err(|e| format!("invalid compile-time LUXPROXY_DEFAULT_PSK_BYTES: {e}"))?,
    ),
    None => None,
  };
  let key_bytes = derive_psk(dongle_serial, salt, alg, order, truncate)?;
  Ok(Some(PskCredentials {
    identity: identity.to_string(),
    key_bytes,
    source: PskSource::CompileTimeDerived,
  }))
}

pub fn has_compile_time_psk_defaults() -> bool {
  non_empty(COMPILE_TIME_PSK_IDENTITY).is_some() && non_empty(COMPILE_TIME_SALT).is_some()
}

pub fn compile_time_cipher_suite() -> Option<&'static str> {
  non_empty(COMPILE_TIME_CIPHER_SUITE)
}

pub fn compile_time_github_repo() -> Option<&'static str> {
  non_empty(COMPILE_TIME_GITHUB_REPO)
}

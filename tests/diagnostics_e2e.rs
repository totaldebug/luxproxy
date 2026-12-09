use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

use luxproxy_diag::probe::{parse_dongle_http_body, run_diagnostics, ProbeConfig};
use luxproxy_diag::protocol::{
  build_read_registers_frame, build_read_registers_response, decode_inverter_info_from_hold_regs,
  modbus_crc16, parse_dataframe, DEVICE_FUNC_READ_HOLD, DEVICE_FUNC_READ_INPUT,
};
use luxproxy_diag::psk::{
  derive_psk, parse_psk_hex, ConcatOrder, HashAlgorithm, PskCredentials, PskSource,
};
use luxproxy_diag::redact::Redactor;
use luxproxy_diag::report::{build_github_issue_url, DiagnosticReport, HardwareDetails};

#[test]
fn modbus_crc16_matches_standard_vector() {
  // Standard Modbus RTU CRC-16 check value for ASCII "123456789" is 0x4B37
  assert_eq!(modbus_crc16(b"123456789"), 0x4B37);
}

#[test]
fn hold_registers_auto_detect_firmware_and_model() {
  // Build 12 hold registers with firmware prefix "cBAA" (reg 7..8), version 0x1A1B (reg 9), sub 0x0102 (reg 10)
  let mut regs = vec![0u16; 12];
  regs[0] = 0x1234;
  regs[1] = 0x0056;
  regs[7] = u16::from_le_bytes(*b"cB");
  regs[8] = u16::from_le_bytes(*b"AA");
  regs[9] = u16::from_le_bytes([0x1A, 0x1B]);
  regs[10] = u16::from_le_bytes([0x01, 0x02]);

  let info = decode_inverter_info_from_hold_regs(&regs).expect("should detect inverter info");
  assert_eq!(info.firmware_prefix, "cBAA");
  assert_eq!(info.firmware_version, "cBAA-1A1B (sub 0102)");
  assert!(info.model_guess.contains("SNA"));
  assert_eq!(info.hold_model_hex, "0x00561234");

  let resp = build_read_registers_response(
    2,
    "BA12345678",
    "INV0011223",
    DEVICE_FUNC_READ_HOLD,
    0,
    &regs,
  );
  let parsed = parse_dataframe(&resp).expect("should parse frame");
  assert_eq!(parsed.detected_inverter, Some(info));
}

#[test]
fn dataframe_request_and_response_round_trip() {
  let req = build_read_registers_frame(2, "BA12345678", "INV0011223", DEVICE_FUNC_READ_HOLD, 0, 4);
  assert_eq!(req.len(), 38);
  assert_eq!(&req[0..2], &[0xA1, 0x1A]);

  let resp = build_read_registers_response(
    2,
    "BA12345678",
    "INV0011223",
    DEVICE_FUNC_READ_HOLD,
    0,
    &[0x0102, 0x0304, 0x0506, 0x0708],
  );
  let parsed = parse_dataframe(&resp).expect("response should parse");
  assert_eq!(parsed.protocol_version, 2);
  assert_eq!(parsed.dongle_serial_raw, "BA12345678");
  assert_eq!(parsed.inverter_serial_raw.as_deref(), Some("INV0011223"));
  assert_eq!(parsed.device_function, Some(DEVICE_FUNC_READ_HOLD));
  assert_eq!(parsed.register_byte_count, Some(8));
  assert_eq!(parsed.crc_valid, Some(true));
}

#[test]
fn dataframe_rejects_bad_prefix_and_short_input() {
  assert!(parse_dataframe(&[0x00, 0x01]).is_err());
  let mut bad = vec![0u8; 24];
  bad[0] = 0xDE;
  bad[1] = 0xAD;
  assert!(parse_dataframe(&bad).is_err());
}

#[test]
fn psk_derivation_and_hex_parsing() {
  let sha256_key = derive_psk(
    "BA12345678",
    "test-salt",
    HashAlgorithm::Sha256,
    ConcatOrder::SnThenSalt,
    Some(16),
  )
  .expect("sha256 derivation should succeed");
  assert_eq!(sha256_key.len(), 16);

  let sha256_rev = derive_psk(
    "BA12345678",
    "test-salt",
    HashAlgorithm::Sha256,
    ConcatOrder::SaltThenSn,
    Some(16),
  )
  .expect("salt+sn derivation should succeed");
  assert_ne!(sha256_key, sha256_rev);

  let hmac_key = derive_psk(
    "BA12345678",
    "test-salt",
    HashAlgorithm::HmacSha256,
    ConcatOrder::SnThenSalt,
    None,
  )
  .expect("hmac derivation should succeed");
  assert_eq!(hmac_key.len(), 32);

  let parsed = parse_psk_hex("0xDE:AD:BE:EF 01 02").expect("valid hex");
  assert_eq!(parsed, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);
  assert!(parse_psk_hex("not-hex!").is_err());
}

#[test]
fn redactor_masks_serials_ips_and_hex_dumps() {
  let mut redactor = Redactor::new();
  redactor.add_serial("BA98765432");
  redactor.add_serial("INV5544332");
  redactor.add_secret_text("super-secret-id");
  redactor.add_secret_bytes(&[0xAA, 0xBB, 0xCC, 0xDD]);
  redactor.add_ip("192.168.42.99");

  assert_eq!(
    Redactor::redact_serial("BA98765432"),
    "BA******** (10 chars)"
  );
  assert_eq!(
    Redactor::redact_serial("0000000000"),
    "0000000000 (broadcast)"
  );
  assert_eq!(Redactor::redact_ip("10.10.10.1"), "10.10.10.1 (setup AP)");
  assert_eq!(
    Redactor::redact_ip("192.168.42.99"),
    "192.168.x.x (private LAN)"
  );

  let frame =
    build_read_registers_frame(2, "BA98765432", "INV5544332", DEVICE_FUNC_READ_HOLD, 0, 4);
  let redacted_hex = redactor.redact_bytes_to_hex(&frame);
  // ASCII "BA98765432" in hex is "42 41 39 38 37 36 35 34 33 32"
  assert!(!redacted_hex.contains("42 41 39 38"));
  assert!(redacted_hex.contains("XX XX XX XX XX XX XX XX XX XX"));

  let raw_text =
    "Connected to 192.168.42.99 with BA98765432 / super-secret-id / aabbccdd / MAC 84:9D:C2:95:F8:0E";
  let scrubbed = redactor.scrub_text(raw_text);
  assert!(!scrubbed.contains("192.168.42.99"));
  assert!(!scrubbed.contains("BA98765432"));
  assert!(!scrubbed.contains("super-secret-id"));
  assert!(!scrubbed.contains("aabbccdd"));
  assert!(!scrubbed.contains("95:F8:0E"));
  assert!(scrubbed.contains("84:9D:C2:**:**:**"));
}

#[test]
fn dongle_http_parser_extracts_emw1290_metadata() {
  let html = r#"
    <table>
      <tr><td>Module Name</td><td>EMW1290</td></tr>
      <tr><td>MAC</td><td>84:9D:C2:95:F8:0E</td></tr>
      <tr><td>SDK Version</td><td>MX1290002.032.002</td></tr>
      <tr><td>Software Version</td><td>ATV1.20@MX1290</td></tr>
      <tr><td>Web Version</td><td>web_V1.0.0</td></tr>
    </table>
  "#;
  let info = parse_dongle_http_body(html);
  assert_eq!(info.module_name.as_deref(), Some("EMW1290"));
  assert_eq!(info.sdk_version.as_deref(), Some("MX1290002.032.002"));
  assert_eq!(info.software_version.as_deref(), Some("ATV1.20@MX1290"));
  assert_eq!(info.web_version.as_deref(), Some("web_V1.0.0"));
  assert_eq!(
    info.summary_string().as_deref(),
    Some("EMW1290 / SW ATV1.20@MX1290 / SDK MX1290002.032.002 / Web web_V1.0.0")
  );
}

#[test]
fn github_issue_url_truncates_large_bodies() {
  let (short_url, truncated) = build_github_issue_url(
    "totaldebug/luxproxy",
    "[Dongle Report] Test",
    "Short body",
    "report.md",
  );
  assert!(!truncated);
  assert!(short_url.contains("Short%20body"));

  let big_body = "x".repeat(10_000);
  let (fallback_url, truncated_big) = build_github_issue_url(
    "totaldebug/luxproxy",
    "[Dongle Report] Big",
    &big_body,
    "luxproxy-report-123.md",
  );
  assert!(truncated_big);
  assert!(fallback_url.contains("luxproxy-report-123.md"));
}

fn start_mock_tls_psk_dongle(
  expected_identity: &'static str,
  expected_psk: Vec<u8>,
  dongle_sn: &'static str,
  inverter_sn: &'static str,
  max_connections: usize,
) -> (u16, thread::JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
  let port = listener.local_addr().unwrap().port();

  let mut builder = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).unwrap();
  builder
    .set_min_proto_version(Some(SslVersion::TLS1_2))
    .unwrap();
  builder
    .set_max_proto_version(Some(SslVersion::TLS1_2))
    .unwrap();
  builder
    .set_cipher_list("PSK-AES128-CBC-SHA:@SECLEVEL=0")
    .unwrap();

  let expected_psk_arc = Arc::new(expected_psk);
  builder.set_psk_server_callback(move |_ssl, identity, psk_buf| {
    let Some(id_bytes) = identity else {
      return Ok(0);
    };
    if id_bytes != expected_identity.as_bytes() {
      return Ok(0);
    }
    let key = expected_psk_arc.as_slice();
    if key.len() > psk_buf.len() {
      return Ok(0);
    }
    psk_buf[..key.len()].copy_from_slice(key);
    Ok(key.len())
  });
  let acceptor = Arc::new(builder.build());

  let handle = thread::spawn(move || {
    for _ in 0..max_connections {
      let Ok((stream, _)) = listener.accept() else {
        break;
      };
      let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
      let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
      let acc = Arc::clone(&acceptor);
      thread::spawn(move || {
        let Ok(mut tls_stream) = acc.accept(stream) else {
          return;
        };
        let mut buf = [0u8; 512];
        loop {
          match tls_stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
              if let Ok(req) = parse_dataframe(&buf[..n]) {
                let func = req.device_function.unwrap_or(DEVICE_FUNC_READ_HOLD);
                let resp = build_read_registers_response(
                  2,
                  dongle_sn,
                  inverter_sn,
                  func,
                  0,
                  &[100, 200, 300, 400],
                );
                if tls_stream.write_all(&resp).is_err() {
                  break;
                }
                let _ = tls_stream.flush();
              }
            }
          }
        }
      });
    }
  });

  (port, handle)
}

#[test]
fn e2e_tls_psk_mock_dongle_succeeds_and_redacts_all_secrets() {
  let identity = "lux-test-identity";
  let psk_bytes = vec![
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
  ];
  let dongle_sn = "BA98765432";
  let inverter_sn = "INV5544332";

  // Allow enough connections for: TCP probe, plain probe, cipher attempts, and reconnect check.
  let (port, _server) =
    start_mock_tls_psk_dongle(identity, psk_bytes.clone(), dongle_sn, inverter_sn, 16);

  let config = ProbeConfig {
    host: "127.0.0.1".to_string(),
    port,
    dongle_serial: dongle_sn.to_string(),
    inverter_serial: inverter_sn.to_string(),
    psk: Some(PskCredentials {
      identity: identity.to_string(),
      key_bytes: psk_bytes.clone(),
      source: PskSource::ManualHex,
    }),
    preferred_cipher: Some("PSK-AES128-CBC-SHA".to_string()),
    connect_timeout: Duration::from_secs(3),
    read_timeout: Duration::from_secs(3),
    idle_test_duration: Duration::from_millis(200),
    skip_idle_test: false,
  };

  let mut redactor = Redactor::new();
  let outcome = run_diagnostics(&config, &mut redactor, |_| {});

  assert!(outcome.tcp.reachable);
  assert!(!outcome.plain_protocol.valid_dataframe);
  assert!(outcome.tls_psk.handshake_succeeded);
  assert_eq!(
    outcome.tls_psk.negotiated_tls_version.as_deref(),
    Some("TLSv1.2")
  );
  assert_eq!(outcome.inner_exchanges.len(), 2);
  assert!(outcome.inner_exchanges[0].valid_dataframe);
  assert_eq!(
    outcome.inner_exchanges[0]
      .parsed_frame
      .as_ref()
      .and_then(|f| f.crc_valid),
    Some(true)
  );
  assert!(outcome.inner_exchanges[1].valid_dataframe);
  assert_eq!(
    outcome.inner_exchanges[1]
      .parsed_frame
      .as_ref()
      .and_then(|f| f.device_function),
    Some(DEVICE_FUNC_READ_INPUT)
  );
  assert!(outcome.stability.post_idle_read_succeeded);
  assert!(outcome.stability.reconnect_succeeded);
  assert_eq!(outcome.proxy_feasible, "YES_VERIFIED");

  let hardware = HardwareDetails {
    dongle_type: "E-WIFI ENC".to_string(),
    connection_mode: "Home LAN".to_string(),
    inverter_model: "LuxPower SNA 5000".to_string(),
    firmware_version: "v3.1".to_string(),
    dongle_firmware: "EMW1290 / SW ATV1.20@MX1290".to_string(),
    host_redacted: Redactor::redact_ip("127.0.0.1"),
    port,
    dongle_serial_redacted: Redactor::redact_serial(dongle_sn),
    inverter_serial_redacted: Redactor::redact_serial(inverter_sn),
    cloud_stayed_online: "Yes".to_string(),
    user_notes: String::new(),
  };
  let report = DiagnosticReport::new(hardware, outcome);
  let md = report.to_redacted_markdown(&redactor);
  let json = report.to_redacted_json(&redactor).expect("json report");
  let psk_hex = hex::encode(&psk_bytes);

  assert!(md.contains("Decoded Hold Registers (0..4)"));
  assert!(md.contains("Decoded Input Registers (0..4)"));
  assert!(md.contains("| 0 | 100 | `0x0064` |"));

  for rendered in [&md, &json] {
    assert!(!rendered.contains(dongle_sn), "dongle serial leaked!");
    assert!(!rendered.contains(inverter_sn), "inverter serial leaked!");
    assert!(!rendered.contains(identity), "PSK identity leaked!");
    assert!(!rendered.contains(&psk_hex), "PSK hex leaked!");
  }
}

#[test]
fn e2e_tls_psk_wrong_key_reports_handshake_failed() {
  let (port, _server) = start_mock_tls_psk_dongle(
    "lux-test-identity",
    vec![0x11; 16],
    "BA98765432",
    "INV5544332",
    16,
  );

  let config = ProbeConfig {
    host: "127.0.0.1".to_string(),
    port,
    dongle_serial: "BA98765432".to_string(),
    inverter_serial: "0000000000".to_string(),
    psk: Some(PskCredentials {
      identity: "lux-test-identity".to_string(),
      key_bytes: vec![0x22; 16],
      source: PskSource::ManualHex,
    }),
    preferred_cipher: Some("PSK-AES128-CBC-SHA".to_string()),
    connect_timeout: Duration::from_secs(2),
    read_timeout: Duration::from_secs(2),
    idle_test_duration: Duration::from_millis(100),
    skip_idle_test: true,
  };

  let mut redactor = Redactor::new();
  let outcome = run_diagnostics(&config, &mut redactor, |_| {});

  assert!(outcome.tcp.reachable);
  assert!(!outcome.tls_psk.handshake_succeeded);
  assert_eq!(outcome.proxy_feasible, "TLS_PSK_HANDSHAKE_FAILED");
}

#[test]
fn e2e_plain_unencrypted_dongle_detected() {
  let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
  let port = listener.local_addr().unwrap().port();
  let _server = thread::spawn(move || {
    for _ in 0..3 {
      let Ok((mut stream, _)) = listener.accept() else {
        break;
      };
      let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
      let mut buf = [0u8; 256];
      if let Ok(n) = stream.read(&mut buf) {
        if n > 0 {
          let resp = build_read_registers_response(
            2,
            "BA11223344",
            "INV9988776",
            DEVICE_FUNC_READ_HOLD,
            0,
            &[42, 43],
          );
          let _ = stream.write_all(&resp);
        }
      }
    }
  });

  let config = ProbeConfig {
    host: "127.0.0.1".to_string(),
    port,
    dongle_serial: "BA11223344".to_string(),
    inverter_serial: "0000000000".to_string(),
    psk: Some(PskCredentials {
      identity: "lux-test-identity".to_string(),
      key_bytes: vec![0x11; 16],
      source: PskSource::CompileTimeDerived,
    }),
    preferred_cipher: None,
    connect_timeout: Duration::from_secs(2),
    read_timeout: Duration::from_secs(2),
    idle_test_duration: Duration::from_millis(100),
    skip_idle_test: true,
  };

  let mut redactor = Redactor::new();
  let outcome = run_diagnostics(&config, &mut redactor, |_| {});
  assert!(outcome.tcp.reachable);
  assert!(outcome.plain_protocol.valid_dataframe);
  assert!(outcome.tls_psk.attempts.is_empty());
  assert_eq!(outcome.proxy_feasible, "UNENCRYPTED_NO_PROXY_NEEDED");
}

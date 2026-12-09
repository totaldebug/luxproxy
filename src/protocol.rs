use serde::{Deserialize, Serialize};

pub const FRAME_PREFIX: [u8; 2] = [0xA1, 0x1A];
pub const TCP_FUNC_HEARTBEAT: u8 = 0xC1;
pub const TCP_FUNC_TRANSLATED_DATA: u8 = 0xC2;
pub const TCP_FUNC_READ_PARAM: u8 = 0xC3;
pub const TCP_FUNC_WRITE_PARAM: u8 = 0xC4;

pub const DEVICE_FUNC_READ_HOLD: u8 = 0x03;
pub const DEVICE_FUNC_READ_INPUT: u8 = 0x04;

/// Compute standard Modbus RTU CRC-16 (polynomial 0xA001, initial value 0xFFFF).
pub fn modbus_crc16(data: &[u8]) -> u16 {
  let mut crc: u16 = 0xFFFF;
  for &byte in data {
    crc ^= u16::from(byte);
    for _ in 0..8 {
      if crc & 0x0001 != 0 {
        crc = (crc >> 1) ^ 0xA001;
      } else {
        crc >>= 1;
      }
    }
  }
  crc
}

/// Format a serial number into exactly 10 ASCII bytes, right-padded with '0' if shorter
/// or truncated to 10 bytes if longer.
pub fn format_serial_10(serial: &str) -> [u8; 10] {
  let mut out = [b'0'; 10];
  let bytes = serial.as_bytes();
  let copy_len = bytes.len().min(10);
  out[..copy_len].copy_from_slice(&bytes[..copy_len]);
  out
}

/// Build a read-only LuxPower TCP DataFrame for Read Hold (0x03) or Read Input (0x04) registers.
pub fn build_read_registers_frame(
  protocol_version: u16,
  dongle_serial: &str,
  inverter_serial: &str,
  device_func: u8,
  start_register: u16,
  register_count: u16,
) -> Vec<u8> {
  let dongle_bytes = format_serial_10(dongle_serial);
  let inverter_bytes = format_serial_10(inverter_serial);

  // Inner translated data payload: 16 bytes + 2 bytes CRC-16 = 18 bytes
  let mut inner = Vec::with_capacity(18);
  inner.push(0x00); // address: client request
  inner.push(device_func);
  inner.extend_from_slice(&inverter_bytes);
  inner.extend_from_slice(&start_register.to_le_bytes());
  inner.extend_from_slice(&register_count.to_le_bytes());

  let crc = modbus_crc16(&inner);
  inner.extend_from_slice(&crc.to_le_bytes());

  // Outer frame length = addr(1) + tcp_func(1) + dongle_sn(10) + data_len(2) + inner(18) = 32
  let frame_len: u16 = (1 + 1 + 10 + 2 + inner.len()) as u16;

  let mut frame = Vec::with_capacity(6 + usize::from(frame_len));
  frame.extend_from_slice(&FRAME_PREFIX);
  frame.extend_from_slice(&protocol_version.to_le_bytes());
  frame.extend_from_slice(&frame_len.to_le_bytes());
  frame.push(0x01); // outer address
  frame.push(TCP_FUNC_TRANSLATED_DATA);
  frame.extend_from_slice(&dongle_bytes);
  frame.extend_from_slice(&(inner.len() as u16).to_le_bytes());
  frame.extend_from_slice(&inner);
  frame
}

/// Build a valid LuxPower TCP DataFrame response (used in tests and mock servers).
pub fn build_read_registers_response(
  protocol_version: u16,
  dongle_serial: &str,
  inverter_serial: &str,
  device_func: u8,
  start_register: u16,
  registers: &[u16],
) -> Vec<u8> {
  let dongle_bytes = format_serial_10(dongle_serial);
  let inverter_bytes = format_serial_10(inverter_serial);
  let byte_count = (registers.len() * 2) as u8;

  let mut inner = Vec::with_capacity(17 + usize::from(byte_count));
  inner.push(0x01); // address: inverter response
  inner.push(device_func);
  inner.extend_from_slice(&inverter_bytes);
  inner.extend_from_slice(&start_register.to_le_bytes());
  inner.push(byte_count);
  for &reg in registers {
    inner.extend_from_slice(&reg.to_le_bytes());
  }
  let crc = modbus_crc16(&inner);
  inner.extend_from_slice(&crc.to_le_bytes());

  let frame_len: u16 = (1 + 1 + 10 + 2 + inner.len()) as u16;
  let mut frame = Vec::with_capacity(6 + usize::from(frame_len));
  frame.extend_from_slice(&FRAME_PREFIX);
  frame.extend_from_slice(&protocol_version.to_le_bytes());
  frame.extend_from_slice(&frame_len.to_le_bytes());
  frame.push(0x01);
  frame.push(TCP_FUNC_TRANSLATED_DATA);
  frame.extend_from_slice(&dongle_bytes);
  frame.extend_from_slice(&(inner.len() as u16).to_le_bytes());
  frame.extend_from_slice(&inner);
  frame
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParsedDataFrame {
  pub protocol_version: u16,
  pub frame_length: u16,
  pub tcp_function: u8,
  pub tcp_function_name: String,
  pub dongle_serial_raw: String,
  pub inverter_serial_raw: Option<String>,
  pub device_function: Option<u8>,
  pub register_byte_count: Option<u8>,
  pub crc_valid: Option<bool>,
}

pub fn tcp_function_name(func: u8) -> &'static str {
  match func {
    TCP_FUNC_HEARTBEAT => "HEARTBEAT (0xC1)",
    TCP_FUNC_TRANSLATED_DATA => "TRANSLATED_DATA (0xC2)",
    TCP_FUNC_READ_PARAM => "READ_PARAM (0xC3)",
    TCP_FUNC_WRITE_PARAM => "WRITE_PARAM (0xC4)",
    _ => "UNKNOWN",
  }
}

/// Attempt to parse a LuxPower TCP DataFrame from raw bytes.
pub fn parse_dataframe(buf: &[u8]) -> Result<ParsedDataFrame, String> {
  if buf.len() < 18 {
    return Err(format!(
      "frame too short: got {} bytes, need at least 18",
      buf.len()
    ));
  }
  if buf[0..2] != FRAME_PREFIX {
    return Err(format!(
      "unexpected frame prefix: 0x{:02X}{:02X} (expected 0xA11A)",
      buf[0], buf[1]
    ));
  }

  let protocol_version = u16::from_le_bytes([buf[2], buf[3]]);
  let frame_length = u16::from_le_bytes([buf[4], buf[5]]);
  let expected_total = 6 + usize::from(frame_length);
  if buf.len() < expected_total {
    return Err(format!(
      "incomplete frame: header declares {} total bytes, received {}",
      expected_total,
      buf.len()
    ));
  }

  let tcp_function = buf[7];
  let dongle_serial_raw = String::from_utf8_lossy(&buf[8..18]).to_string();

  let mut inverter_serial_raw = None;
  let mut device_function = None;
  let mut register_byte_count = None;
  let mut crc_valid = None;

  if tcp_function == TCP_FUNC_TRANSLATED_DATA && expected_total >= 20 {
    let data_len = usize::from(u16::from_le_bytes([buf[18], buf[19]]));
    if expected_total >= 20 + data_len && data_len >= 17 {
      let inner = &buf[20..20 + data_len];
      device_function = Some(inner[1]);
      inverter_serial_raw = Some(String::from_utf8_lossy(&inner[2..12]).to_string());
      register_byte_count = Some(inner[14]);

      let payload_without_crc = &inner[..inner.len() - 2];
      let recv_crc = u16::from_le_bytes([inner[inner.len() - 2], inner[inner.len() - 1]]);
      let calc_crc = modbus_crc16(payload_without_crc);
      crc_valid = Some(recv_crc == calc_crc);
    }
  }

  Ok(ParsedDataFrame {
    protocol_version,
    frame_length,
    tcp_function,
    tcp_function_name: tcp_function_name(tcp_function).to_string(),
    dongle_serial_raw,
    inverter_serial_raw,
    device_function,
    register_byte_count,
    crc_valid,
  })
}

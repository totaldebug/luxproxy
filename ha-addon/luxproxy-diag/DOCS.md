# LuxPower Encrypted Dongle Diagnostics (Home Assistant Add-on)

This add-on runs a one-shot, read-only diagnostic check against your LuxPower encrypted dongle (`E-WIFI ENC` / `E-LAN ENC`) to verify whether local TLS-PSK connections work on your network.

## How to Use

1. Open the **Configuration** tab of this add-on.
2. Enter your dongle's LAN IP address (`dongle_host`) and 10-character dongle serial number (`dongle_serial`).
3. If your build does not include pre-configured PSK derivation defaults, optionally enter `psk_identity` and `psk_hex` (or `psk_salt`).
4. Click **Save**, then go to the **Info** tab and click **Start**.
5. Open the **Log** tab to watch each diagnostic stage run and view the redacted Markdown report.
6. The redacted report is also saved to `/share/luxproxy-diag/` so you can download or copy it into a GitHub Issue.

## Privacy & Safety

- This tool is 100% read-only and never writes settings to your inverter.
- Your dongle serial number, inverter serial number, PSK credentials, and LAN IP address are automatically redacted before the report is printed or saved.

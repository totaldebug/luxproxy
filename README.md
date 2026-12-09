# luxproxy-diag

`luxproxy-diag` is a small, read-only diagnostic tool that helps test whether local TLS-PSK connections work with encrypted LuxPower dongles (`E-WIFI ENC` and `E-LAN ENC`).
It guides you through a few simple questions, runs a series of safe read-only network checks against your dongle, automatically scrubs all sensitive information, and prepares a report you can share on GitHub.

> [!IMPORTANT]
> This tool is **100% read-only**.
> It never writes settings, schedules, or commands to your inverter.

---

## What It Checks

1. **TCP Reachability:** Confirms whether port `8000` on your dongle accepts local connections (on your home LAN or on the dongle's `10.10.10.1` setup Wi-Fi hotspot).
2. **Plain TCP Check:** Verifies whether the dongle answers unencrypted LuxPower `DataFrame` packets (to confirm encryption is active).
3. **TLS-PSK Handshake:** Tests TLS 1.2 Pre-Shared Key negotiation using OpenSSL and logs the exact negotiated cipher suite or error alert.
4. **Inner `DataFrame` Probe:** Sends read-only Hold Register (`0..40`) and Input Register (`0..40`) requests over the encrypted tunnel and checks the response and Modbus CRC-16.
5. **Idle & Reconnect Check:** Holds the session open briefly (default 10 seconds), sends a follow-up read, and tests an immediate reconnect.

---

## Privacy & Automatic Redaction

Before any report is printed or saved to disk, `luxproxy-diag` automatically removes:

- Your **dongle serial number** (replaced with `BA******** (10 chars)` in text, JSON, and inside raw packet hex dumps).
- Your **inverter serial number** (redacted the same way).
- Your **TLS-PSK identity, key, and salt** (never written to logs or reports - only byte length and source type are recorded).
- Your **home LAN IP address** (masked to `192.168.x.x (private LAN)` while keeping `10.10.10.1 (setup AP)` visible for diagnostics).

You can inspect the saved `.md` and `.json` files in any text editor before submitting them.

---

## How to Run It

### Option 1: Standalone App (Windows, macOS, Linux) - Recommended

Use this option if you have a laptop or desktop on the same Wi-Fi/network as your inverter.
This also lets you test connecting directly to the dongle's setup Wi-Fi hotspot (`10.10.10.1`) if the home LAN test fails.

1. Download the binary for your operating system from the Releases page (or build from source with `cargo build --release`).
2. Run it in a terminal:
   - **macOS / Linux:**
     ```bash
     chmod +x luxproxy-diag
     ./luxproxy-diag
     ```
   - **Windows (PowerShell or Command Prompt):**
     ```powershell
     .\luxproxy-diag.exe
     ```
3. Follow the on-screen prompts.
   Every stage is printed clearly so you can see exactly what is happening.
4. At the end, the tool saves two redacted files (`luxproxy-report-<timestamp>.md` and `.json`) and offers to open a pre-filled GitHub Issue in your browser (or submit directly if you use the `gh` CLI).

### Option 2: Docker

```bash
docker build -t luxproxy-diag .
docker run --rm -it --network host -v "$(pwd):/out" luxproxy-diag --output-dir /out
```

### Option 3: Home Assistant Add-on

A Home Assistant Add-on wrapper is included under [ha-addon/](file:///home/marksie1988/repos/luxproxy/ha-addon).
See [ha-addon/luxproxy-diag/DOCS.md](file:///home/marksie1988/repos/luxproxy/ha-addon/luxproxy-diag/DOCS.md) for setup instructions.
When started, the add-on runs once, prints the full redacted report in the Add-on **Log** tab, and saves a copy to `/share/luxproxy-diag/`.

---

## Submitting Your Report on GitHub

At the end of the run, `luxproxy-diag` gives you three ways to submit:

1. **GitHub CLI (`gh`):** If you already have `gh` logged in, confirm the prompt and the tool creates the issue automatically.
2. **Pre-filled Browser Link:** Confirm the browser prompt to open a GitHub Issue with the title and report pre-filled.
   If the report is longer than a browser URL allows, drag and drop the saved `luxproxy-report-*.md` file into the GitHub issue text box.
3. **Manual Upload:** Open `https://github.com/totaldebug/luxproxy/issues/new` and paste or attach the saved `luxproxy-report-*.md` file.

---

## Maintainer Build Notes (Compile-Time PSK Defaults)

No vendor secrets, salts, or PSK values are stored in this repository.
When building a diagnostic release for testers who should not have to enter PSK parameters manually, you can pass the derivation parameters at compile time via environment variables:

```bash
LUXPROXY_DEFAULT_PSK_IDENTITY="<identity>" \
LUXPROXY_DEFAULT_SALT="<salt>" \
LUXPROXY_DEFAULT_HASH_ALG="sha256" \
LUXPROXY_DEFAULT_CONCAT_ORDER="sn+salt" \
LUXPROXY_DEFAULT_PSK_BYTES="16" \
LUXPROXY_DEFAULT_CIPHER_SUITE="PSK-AES128-CBC-SHA" \
LUXPROXY_DEFAULT_GITHUB_REPO="totaldebug/luxproxy" \
cargo build --release
```

Supported values for `LUXPROXY_DEFAULT_HASH_ALG`: `sha256`, `sha1`, `md5`, `sha512`, `hmac-sha256`.
Supported values for `LUXPROXY_DEFAULT_CONCAT_ORDER`: `sn+salt`, `salt+sn`.
When these variables are omitted (the default for source builds), the CLI prompts for PSK credentials at runtime or accepts them via `--psk-hex` / `--psk-salt` flags.

---

## Development & Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The integration test suite in [tests/diagnostics_e2e.rs](file:///home/marksie1988/repos/luxproxy/tests/diagnostics_e2e.rs) spins up a real local OpenSSL TLS 1.2 PSK mock dongle server speaking LuxPower `DataFrame` packets and verifies handshake negotiation, inner register reads, idle persistence, reconnects, failure reporting, and zero secret leakage.

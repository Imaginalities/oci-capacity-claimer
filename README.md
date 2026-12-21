# oci-capacity-claimer

A lightweight Rust rewrite of [Oracle_Cloud_Out_Of_Capacity_Script](https://github.com/praveenkarunarathne/Oracle_Cloud_Out_Of_Capacity_Script) for provisioning Oracle Cloud Always Free instances (`VM.Standard.A1.Flex` and `VM.Standard.E2.1.Micro`) when a region is out of host capacity.

It compiles to a ~2 MB static `musl` binary and runs in under 2 MB of RAM (single-threaded blocking HTTP over `rustls`, no Python runtime or async executor).

## Credits

Based on [Oracle_Cloud_Out_Of_Capacity_Script](https://github.com/praveenkarunarathne/Oracle_Cloud_Out_Of_Capacity_Script) by [Praveen Karunarathne](https://github.com/praveenkarunarathne). The precheck flow, `.env` layout, OCI retry loop, and Telegram notification format come from that project.

## What it does

- Implements OCI HTTP Signature v1 (RSA-SHA256) directly against Oracle's REST API, including support for the `OCI_API_KEY` footer OCI appends to downloaded `.pem` files.
- Checks free-tier storage (200 GB limit across block and boot volumes), active A1/E2 compute limits, and duplicate active display names before launching.
- Retries across your configured availability domains with adaptive `429 TooManyRequests` backoff.
- Includes `--discover` to fetch your availability domains, subnets, existing instances, and Ubuntu ARM64 image OCIDs straight from OCI, plus `--check` for dry-run preflight validation.
- Sends a Discord webhook notification (with optional user mention) and/or Telegram updates when the instance launches, then prints the public IP and exits `0`.

## Build

Requires Rust (`cargo`). For a portable static Linux binary:

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=gcc cargo build --release --target x86_64-unknown-linux-musl
```

Or build natively for the current host:

```bash
cargo build --release
```

Run the offline self-test (verifies RSA-SHA256 signing, 500/429 retry handling, and webhook delivery against a local mock server):

```bash
./target/x86_64-unknown-linux-musl/release/oci-claimer --self-test
```

## Setup

1. Create an OCI API key in the Oracle Cloud Console under **Profile -> My profile -> API keys -> Add API key**. Download the `.pem` private key and copy the configuration preview into `config` (see `config.example`). Set `key_file` to your `.pem` path.

2. Discover your availability domains, public subnet ID, and image OCIDs:

```bash
./oci-claimer --config ./config --discover
```

3. Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
chmod 600 .env config oci_api_key.pem
```

Key settings in `.env`:

- `SHAPE`: `VM.Standard.A1.Flex` (default, up to 4 OCPUs / 24 GB free tier) or `VM.Standard.E2.1.Micro` (up to 2 instances).
- `OCPUS` / `MEMORY_IN_GBS`: Requested compute resources (e.g. `2` and `12`, or `4` and `24`).
- `SSH_AUTHORIZED_KEYS`: Inline SSH public key string, or a path to a `.pub` file.
- `IMAGE_ID` / `BOOT_VOLUME_SIZE_IN_GBS`: Image OCID and optional boot volume size in GB (50-200). Alternatively, set `BOOT_VOLUME_ID` and leave `IMAGE_ID=xxxx`.
- `DISCORD_WEBHOOK_URL` / `DISCORD_MENTION`: Optional Discord webhook called on success (set `DISCORD_MENTION=<@USER_ID>` to ping yourself).
- `BOT_TOKEN` / `UID`: Optional Telegram bot token and chat ID (leave as `xxxx` to disable).
- `MINIMUM_TIME_INTERVAL`: Minimum wait between launch attempts in seconds (default `1`).

4. Validate credentials, quotas, and the generated launch payload without launching:

```bash
./oci-claimer --check
```

5. Run it:

```bash
./oci-claimer
```

## Running with systemd

Create `/etc/systemd/system/oci-claimer.service`:

```ini
[Unit]
Description=OCI Always Free Capacity Claimer
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/oci-claimer
ExecStart=/opt/oci-claimer/oci-claimer --env /opt/oci-claimer/.env --config /opt/oci-claimer/config
Restart=on-failure
RestartSec=10
MemoryHigh=8M
MemoryMax=10M
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Enable and start it:

```bash
systemctl daemon-reload
systemctl enable --now oci-claimer
journalctl -u oci-claimer -f
```

`Restart=on-failure` keeps the service running across crashes or reboots and stops it cleanly once the instance is created (exit code `0`).

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`) to stay compliant with the upstream repository's `LICENSE` file.

## Disclaimer

Use at your own risk and stay within Oracle Cloud's terms of service and free-tier limits.

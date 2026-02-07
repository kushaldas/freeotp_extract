# FreeOTP Backup Exporter

Parse FreeOTP backup files and generate QR codes scannable by any authenticator app.

## Setup

```bash
uv pip install qrcode pillow javaobj-py3 cryptography
```

## Usage

```bash
# Parse encrypted backup (will prompt for password)
python freeotp_parser.py externalBackup

# With password on command line
python freeotp_parser.py externalBackup --password "my_password"

# Custom output directory + terminal QR display
python freeotp_parser.py externalBackup -o ./my_qrcodes/ --show

# Generate printable HTML page with embedded QR codes
python freeotp_parser.py externalBackup --html

# All options
python freeotp_parser.py externalBackup -o ./out/ --show --html --password "pw"
```

## Supported formats

**FreeOTP 2.x (current)** — Java Object Serialization binary. The app's
"Backup" function produces this format. Secrets are AES-GCM encrypted with a
password-derived master key (PBKDF2-HMAC-SHA512, 100k iterations). You'll
need to provide the backup password you set in the app.

**FreeOTP 1.x (legacy)** — Android SharedPreferences XML with plaintext
JSON token data. No password required.

The format is auto-detected from the file contents.

## How it works

1. Detects file format (Java binary vs XML)
2. For encrypted backups: derives the AES master key from your password via PBKDF2,
   then decrypts each token's secret using AES-GCM
3. Builds standard `otpauth://` URIs for each token
4. Generates QR code PNGs (and optionally an HTML page or terminal output)

Secrets are never printed to the terminal — they only appear in the QR codes.

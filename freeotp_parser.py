#!/usr/bin/env python3
"""Parse FreeOTP backup files and generate QR codes for token migration.

Supports:
- FreeOTP 2.x: Java-serialized binary backup with AES-GCM encrypted secrets
  (password required). This is the format produced by the app's "Backup" function.
- Legacy FreeOTP 1.x: XML SharedPreferences with plaintext JSON token data
  (no password needed).
"""

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import sys
import urllib.parse

import javaobj
import qrcode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


JAVA_SERIALIZATION_MAGIC = b"\xac\xed"


# ---------------------------------------------------------------------------
# GSON byte[] decoding
# ---------------------------------------------------------------------------

def decode_gson_bytes(value):
    """Decode a GSON-serialized byte[] field.

    GSON serializes Java byte[] as a JSON array of signed integers (-128..127).
    Convert to Python bytes.
    """
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return base64.b64decode(value)
    if isinstance(value, list):
        return bytes(b & 0xFF for b in value)
    raise ValueError(f"unexpected byte[] type: {type(value)}")


# ---------------------------------------------------------------------------
# GCM parameter DER parsing
# ---------------------------------------------------------------------------

def parse_gcm_params_der(der_bytes):
    """Parse DER-encoded GCM AlgorithmParameters to extract IV and tag length.

    Java's AlgorithmParameters for AES/GCM encodes as:
        SEQUENCE { OCTET STRING (nonce), INTEGER (tagLen) DEFAULT 12 }
    """
    if der_bytes[0] != 0x30:
        raise ValueError(f"Expected SEQUENCE (0x30), got 0x{der_bytes[0]:02x}")
    pos = 2  # skip tag + length (single-byte lengths expected)

    if der_bytes[pos] != 0x04:
        raise ValueError(f"Expected OCTET STRING (0x04), got 0x{der_bytes[pos]:02x}")
    iv_len = der_bytes[pos + 1]
    iv = der_bytes[pos + 2 : pos + 2 + iv_len]
    pos += 2 + iv_len

    tag_len = 12  # ASN.1 DEFAULT
    if pos < len(der_bytes) and der_bytes[pos] == 0x02:
        int_byte_len = der_bytes[pos + 1]
        tag_len = int.from_bytes(der_bytes[pos + 2 : pos + 2 + int_byte_len], "big")

    return bytes(iv), tag_len


# ---------------------------------------------------------------------------
# AES-GCM decrypt helper
# ---------------------------------------------------------------------------

def decrypt_aes_gcm(key_bytes, ciphertext, params_der, aad):
    """Decrypt AES/GCM/NoPadding ciphertext using DER-encoded parameters."""
    iv, _tag_len = parse_gcm_params_der(params_der)
    aesgcm = AESGCM(key_bytes)
    return aesgcm.decrypt(iv, ciphertext, aad)


# ---------------------------------------------------------------------------
# Encrypted backup parsing (FreeOTP 2.x)
# ---------------------------------------------------------------------------

def decrypt_master_key(master_key_json, password):
    """Derive password key via PBKDF2 and decrypt the AES master key."""
    salt = decode_gson_bytes(master_key_json["mSalt"])
    iterations = master_key_json["mIterations"]
    algo = master_key_json["mAlgorithm"]

    # Map Java algorithm name to hashlib name
    if "SHA512" in algo.upper():
        hash_name = "sha512"
    else:
        hash_name = "sha1"

    pwd_key = hashlib.pbkdf2_hmac(
        hash_name, password.encode("utf-8"), salt, iterations, dklen=len(salt)
    )

    ek = master_key_json["mEncryptedKey"]
    ciphertext = decode_gson_bytes(ek["mCipherText"])
    params = decode_gson_bytes(ek["mParameters"])
    aad = ek["mToken"].encode("utf-8")

    return decrypt_aes_gcm(pwd_key, ciphertext, params, aad)


def decrypt_token_secret(encrypted_key_json, master_key_bytes):
    """Decrypt a token's secret key using the master key."""
    ciphertext = decode_gson_bytes(encrypted_key_json["mCipherText"])
    params = decode_gson_bytes(encrypted_key_json["mParameters"])
    aad = encrypted_key_json["mToken"].encode("utf-8")
    return decrypt_aes_gcm(master_key_bytes, ciphertext, params, aad)


def parse_token_metadata(token_json_str):
    """Parse a token metadata JSON string into our standard dict."""
    data = json.loads(token_json_str)
    return {
        "issuer": data.get("issuerExt") or data.get("issuerInt") or "",
        "label": data.get("label") or "",
        "algo": (data.get("algo") or "SHA1").upper(),
        "type": (data.get("type") or "TOTP").upper(),
        "digits": data.get("digits") or 6,
        "period": data.get("period") or 30,
        "counter": data.get("counter") or 0,
    }


def load_java_serialized(filepath):
    """Load a Java ObjectOutputStream binary file and return a dict of entries."""
    with open(filepath, "rb") as f:
        obj = javaobj.load(f)
    return dict(obj)


def parse_encrypted_backup(filepath, password):
    """Parse a FreeOTP 2.x encrypted backup file."""
    entries = load_java_serialized(filepath)

    # Decrypt master key
    master_key_str = entries.get("masterKey")
    if not master_key_str:
        print("Error: no masterKey entry in backup", file=sys.stderr)
        sys.exit(1)

    master_key_json = json.loads(str(master_key_str))

    try:
        master_key_bytes = decrypt_master_key(master_key_json, password)
    except Exception as e:
        print(f"Error: failed to decrypt master key (wrong password?): {e}", file=sys.stderr)
        sys.exit(1)

    # Find all token UUIDs: keys that have a corresponding {uuid}-token entry
    token_uuids = []
    for key in entries:
        key = str(key)
        if key == "masterKey" or key.endswith("-token"):
            continue
        if f"{key}-token" in entries:
            token_uuids.append(key)

    tokens = []
    for uuid in token_uuids:
        # Parse token metadata
        token_data_str = str(entries[f"{uuid}-token"])
        try:
            token = parse_token_metadata(token_data_str)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Warning: bad token metadata for {uuid}: {e}", file=sys.stderr)
            continue

        # Decrypt secret
        encrypted_entry_str = str(entries[uuid])
        try:
            outer = json.loads(encrypted_entry_str)
            encrypted_key = json.loads(outer["key"])
            secret_bytes = decrypt_token_secret(encrypted_key, master_key_bytes)
        except Exception as e:
            print(f"Warning: failed to decrypt secret for {uuid}: {e}", file=sys.stderr)
            continue

        token["key"] = uuid
        token["secret"] = base64.b32encode(secret_bytes).decode("ascii").rstrip("=")
        tokens.append(token)

    return tokens


# ---------------------------------------------------------------------------
# Legacy XML backup parsing (FreeOTP 1.x)
# ---------------------------------------------------------------------------

def parse_legacy_xml_backup(filepath):
    """Parse a legacy FreeOTP 1.x XML SharedPreferences backup.

    In this format, each token entry is a JSON object containing a 'secret'
    field — either a base64 string (GSON byte[] encoding) or a JSON array of
    signed Java bytes.
    """
    import xml.etree.ElementTree as ET

    tree = ET.parse(filepath)
    root = tree.getroot()

    entries = {}
    for elem in root.findall("string"):
        name = elem.get("name")
        if name and elem.text:
            entries[name] = elem.text.strip()

    # Check if this is actually the new encrypted format stored as XML
    # (e.g. from adb backup or direct SharedPreferences export)
    if "masterKey" in entries:
        return None  # Signal caller to use encrypted parser

    # Get token ordering
    token_order = []
    if "tokenOrder" in entries:
        try:
            token_order = json.loads(entries["tokenOrder"])
        except (json.JSONDecodeError, TypeError):
            pass

    skip_keys = {"tokenOrder"}
    if not token_order:
        token_order = [k for k in entries if k not in skip_keys]

    tokens = []
    for key in token_order:
        raw = entries.get(key)
        if not raw:
            continue

        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            continue

        secret_raw = data.get("secret")
        if not secret_raw:
            continue

        if isinstance(secret_raw, list):
            # Array of signed Java bytes
            secret_bytes = bytes(b & 0xFF for b in secret_raw)
        elif isinstance(secret_raw, str):
            # Base64-encoded (GSON byte[] encoding)
            secret_bytes = base64.b64decode(secret_raw)
        else:
            print(f"Warning: unknown secret format for '{key}'", file=sys.stderr)
            continue

        token = parse_token_metadata(raw)
        token["key"] = key
        token["secret"] = base64.b32encode(secret_bytes).decode("ascii").rstrip("=")
        tokens.append(token)

    return tokens


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def detect_format(filepath):
    """Detect whether the file is Java serialized binary or XML."""
    with open(filepath, "rb") as f:
        magic = f.read(4)

    if magic[:2] == JAVA_SERIALIZATION_MAGIC:
        return "java"
    if magic.lstrip(b"\xef\xbb\xbf").startswith(b"<"):
        return "xml"
    # Try XML anyway (might have leading whitespace)
    try:
        with open(filepath, "r") as f:
            first_char = f.read(256).lstrip()
        if first_char.startswith("<"):
            return "xml"
    except UnicodeDecodeError:
        pass
    return "unknown"


def parse_backup(filepath, password=None):
    """Auto-detect format and parse the backup file. Returns list of token dicts."""
    fmt = detect_format(filepath)

    if fmt == "xml":
        tokens = parse_legacy_xml_backup(filepath)
        if tokens is not None:
            return tokens
        # XML file with masterKey → encrypted format stored as XML
        # Read entries from XML, then decrypt
        import xml.etree.ElementTree as ET

        tree = ET.parse(filepath)
        root = tree.getroot()
        entries = {}
        for elem in root.findall("string"):
            name = elem.get("name")
            if name and elem.text:
                entries[name] = elem.text.strip()

        if password is None:
            password = getpass.getpass("Backup password: ")

        return _parse_encrypted_entries(entries, password)

    elif fmt == "java":
        if password is None:
            password = getpass.getpass("Backup password: ")
        return parse_encrypted_backup(filepath, password)

    else:
        # Try Java first, then XML
        try:
            if password is None:
                password = getpass.getpass("Backup password: ")
            return parse_encrypted_backup(filepath, password)
        except Exception:
            pass
        try:
            tokens = parse_legacy_xml_backup(filepath)
            if tokens is not None:
                return tokens
        except Exception:
            pass
        print("Error: could not detect backup file format", file=sys.stderr)
        sys.exit(1)


def _parse_encrypted_entries(entries, password):
    """Parse encrypted token data from a dict of SharedPreferences entries."""
    master_key_str = entries.get("masterKey")
    if not master_key_str:
        print("Error: no masterKey entry in backup", file=sys.stderr)
        sys.exit(1)

    master_key_json = json.loads(master_key_str)

    try:
        master_key_bytes = decrypt_master_key(master_key_json, password)
    except Exception as e:
        print(f"Error: failed to decrypt master key (wrong password?): {e}", file=sys.stderr)
        sys.exit(1)

    token_uuids = []
    for key in entries:
        if key == "masterKey" or key.endswith("-token"):
            continue
        if f"{key}-token" in entries:
            token_uuids.append(key)

    tokens = []
    for uuid in token_uuids:
        token_data_str = entries[f"{uuid}-token"]
        try:
            token = parse_token_metadata(token_data_str)
        except (json.JSONDecodeError, KeyError) as e:
            print(f"Warning: bad token metadata for {uuid}: {e}", file=sys.stderr)
            continue

        encrypted_entry_str = entries[uuid]
        try:
            outer = json.loads(encrypted_entry_str)
            encrypted_key = json.loads(outer["key"])
            secret_bytes = decrypt_token_secret(encrypted_key, master_key_bytes)
        except Exception as e:
            print(f"Warning: failed to decrypt secret for {uuid}: {e}", file=sys.stderr)
            continue

        token["key"] = uuid
        token["secret"] = base64.b32encode(secret_bytes).decode("ascii").rstrip("=")
        tokens.append(token)

    return tokens


# ---------------------------------------------------------------------------
# otpauth URI + QR generation (unchanged)
# ---------------------------------------------------------------------------

def build_otpauth_uri(token):
    """Build an otpauth:// URI for a token."""
    token_type = token["type"].lower()
    issuer = token["issuer"]
    label = token["label"]

    if issuer and label:
        name = f"{issuer}:{label}"
    elif label:
        name = label
    elif issuer:
        name = issuer
    else:
        name = token["key"]

    params = {
        "secret": token["secret"],
        "algorithm": token["algo"],
        "digits": str(token["digits"]),
    }

    if issuer:
        params["issuer"] = issuer

    if token_type == "totp":
        params["period"] = str(token["period"])
    elif token_type == "hotp":
        params["counter"] = str(token["counter"])

    encoded_name = urllib.parse.quote(name, safe="@:")
    query = urllib.parse.urlencode(params)
    return f"otpauth://{token_type}/{encoded_name}?{query}"


def generate_qr(uri, filepath):
    """Generate a QR code PNG and save to filepath."""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(filepath)


def print_qr_ascii(uri):
    """Print a QR code to the terminal using Unicode block characters."""
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
    qr.add_data(uri)
    qr.make(fit=True)
    qr.print_ascii(tty=sys.stdout.isatty())


def generate_html(tokens, uris, output_path):
    """Generate an HTML page with embedded QR codes and token info."""
    rows = []
    for token, uri in zip(tokens, uris):
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")

        display_name = token["issuer"] or token["label"] or token["key"]
        account = token["label"] if token["issuer"] and token["label"] else ""

        rows.append(
            f"""    <div class="token">
      <img src="data:image/png;base64,{b64}" alt="QR for {display_name}" />
      <div class="info">
        <strong>{display_name}</strong>
        {f'<br/><span class="account">{account}</span>' if account else ''}
        <br/><span class="meta">{token["type"]} &middot; {token["algo"]} &middot; {token["digits"]} digits &middot; {token["period"]}s</span>
      </div>
    </div>"""
        )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>FreeOTP Token Export</title>
<style>
  body {{ font-family: sans-serif; max-width: 900px; margin: 2em auto; padding: 0 1em; }}
  h1 {{ text-align: center; }}
  .token {{ display: flex; align-items: center; gap: 1.5em; margin: 1.5em 0; padding: 1em; border: 1px solid #ddd; border-radius: 8px; }}
  .token img {{ width: 200px; height: 200px; }}
  .info {{ font-size: 1.1em; }}
  .account {{ color: #555; }}
  .meta {{ font-size: 0.85em; color: #888; }}
  @media print {{ .token {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<h1>FreeOTP Token Export</h1>
{"".join(rows)}
</body>
</html>"""

    with open(output_path, "w") as f:
        f.write(html)


def sanitize_filename(name):
    """Turn a token key into a safe filename."""
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)


def print_summary(tokens):
    """Print a summary table of tokens (without secrets)."""
    header = f"{'Issuer':<25} {'Account':<30} {'Type':<6} {'Algo':<8} {'Digits':<7} {'Period':<7}"
    print(header)
    print("-" * len(header))
    for t in tokens:
        issuer = (t["issuer"] or "-")[:25]
        label = (t["label"] or "-")[:30]
        period = str(t["period"]) if t["type"] == "TOTP" else f"c={t['counter']}"
        print(
            f"{issuer:<25} {label:<30} {t['type']:<6} {t['algo']:<8} {t['digits']:<7} {period:<7}"
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Parse FreeOTP backup and generate QR codes for token migration."
    )
    parser.add_argument(
        "input",
        nargs="?",
        default="externalBackup",
        help="Path to FreeOTP backup file (default: externalBackup)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default="./freeotp_qrcodes/",
        help="Output directory for QR code PNGs (default: ./freeotp_qrcodes/)",
    )
    parser.add_argument(
        "--show",
        action="store_true",
        help="Display QR codes in terminal using ASCII art",
    )
    parser.add_argument(
        "--html",
        action="store_true",
        help="Generate an HTML page with all QR codes embedded",
    )
    parser.add_argument(
        "--password",
        default=None,
        help="Backup password (will prompt interactively if not given)",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.input):
        print(f"Error: file not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    tokens = parse_backup(args.input, password=args.password)
    if not tokens:
        print("No tokens found.", file=sys.stderr)
        sys.exit(1)

    print(f"Found {len(tokens)} token(s):\n")
    print_summary(tokens)
    print()

    os.makedirs(args.output, exist_ok=True)

    uris = []
    for token in tokens:
        uri = build_otpauth_uri(token)
        uris.append(uri)

        filename = sanitize_filename(token["key"]) + ".png"
        filepath = os.path.join(args.output, filename)
        generate_qr(uri, filepath)
        print(f"  Saved: {filepath}")

        if args.show:
            print(f"\n  {token['issuer'] or token['label'] or token['key']}:")
            print_qr_ascii(uri)
            print()

    if args.html:
        html_path = os.path.join(args.output, "tokens.html")
        generate_html(tokens, uris, html_path)
        print(f"\n  HTML page: {html_path}")

    print(f"\nDone. {len(tokens)} QR code(s) saved to {args.output}")


if __name__ == "__main__":
    main()

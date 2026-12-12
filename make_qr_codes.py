#!/usr/bin/env python3
# Copyright (c) 2026 Vikrant More <vikrant8051@gmail.com>
# SPDX-License-Identifier: Apache-2.0
"""Generate one QR code image per BAREMIN_MESH device from its identity line, signed or unsigned.

  SIGNED   (production; give BOTH --priv_f and --pub_f_id):
    python3 make_qr_codes.py --lines identity_lines.txt --priv_f priv_f.hex --pub_f_id F1 --out qr_code_signed

  UNSIGNED (POC / bench testing only; give NEITHER --priv_f nor --pub_f_id):
    python3 make_qr_codes.py --lines identity_lines.txt --out qr_code_unsigned
    writes QR codes containing  {"UID":"<16 hex>","PUB_D":"<64 hex>"}  (no PUB_F_ID, no SIG) and prints a warning.
    A release Android app rejects these. Giving only one of --priv_f / --pub_f_id is an error.

identity_lines.txt holds the 86-character lines printed by the PROD firmware on UART, one per line (blank lines and
lines starting with '#' are ignored). Each line is hex for 43 bytes:  A5 || UID[8] || Pub_D[32] || CRC16_LE[2].

For every line the script checks the A5 marker and the CRC. In signed mode it signs  UID || Pub_D  (40 raw bytes, NOT
the hex text) with Ed25519 using Priv_F, verifies its own signature, and writes   <out>/<UID>.png   containing the
compact JSON

  {"UID":"<16 hex>","PUB_D":"<64 hex>","PUB_F_ID":"<2 chars>","SIG":"<128 hex>"}

(upper-case hex, no spaces). The signature covers only the 40 raw bytes UID || Pub_D; the app must verify it with the
Pub_F selected by PUB_F_ID. The script also writes <out>/manifest.csv (uid, pub_d, pub_f_id, sig, qr_text) for your
device database (pub_f_id and sig are empty in unsigned mode). Unsigned images are captioned "<UID> UNSIGNED" so they
cannot be mistaken for production labels. Existing images are not overwritten unless --force is given. Run signed mode
on the offline machine that holds Priv_F.

Requires:  python3 -m pip install cryptography "qrcode[pil]"
"""
import argparse
import csv
import json
import os
import re
import sys

import qrcode
from qrcode.constants import ERROR_CORRECT_M
from PIL import Image, ImageDraw, ImageFont
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HEX86 = re.compile(r"^[0-9A-F]{86}$")


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def parse_line(line: str):
    """Return (uid, pub_d) from an 86-character UART identity line, or raise ValueError."""
    s = line.strip().upper()
    if not HEX86.match(s):
        raise ValueError("not 86 hex characters (got %d)" % len(s))
    raw = bytes.fromhex(s)
    if raw[0] != 0xA5:
        raise ValueError("marker byte is not A5")
    if crc16_ccitt_false(raw[:41]) != (raw[41] | (raw[42] << 8)):
        raise ValueError("CRC mismatch (line damaged while copying?)")
    return raw[1:9], raw[9:41]


def make_qr_image(text: str, caption: str) -> Image.Image:
    qr = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(text)
    qr.make(fit=True)                      # picks the smallest QR version that fits
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    font = ImageFont.load_default()
    pad = 30
    out = Image.new("RGB", (img.width, img.height + pad), "white")
    out.paste(img, (0, 0))
    d = ImageDraw.Draw(out)
    w = d.textlength(caption, font=font)
    d.text(((img.width - w) / 2, img.height + 8), caption, fill="black", font=font)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--priv_f", "--priv", dest="priv_f", default=None,
                    help="file with Priv_F (64 hex chars); together with --pub_f_id selects SIGNED mode")
    ap.add_argument("--lines", default="identity_lines.txt", help="file with the 86-character identity lines")
    ap.add_argument("--pub_f_id", "--pub-f-id", "--key-id", dest="pub_f_id", default=None,
                    help="PUB_F_ID placed in the QR: exactly 2 upper-case ASCII letters/digits, e.g. F1 or 1B")
    ap.add_argument("--out", default=None,
                    help="output folder (default: qr_code_signed when signed, qr_code_unsigned when unsigned)")
    ap.add_argument("--force", action="store_true", help="overwrite existing QR images")
    a = ap.parse_args()

    if (a.priv_f is None) != (a.pub_f_id is None):
        ap.error("give BOTH --priv_f and --pub_f_id for signed QR codes, or NEITHER for unsigned (POC) QR codes")
    signed = a.priv_f is not None
    out_dir = a.out or ("qr_code_signed" if signed else "qr_code_unsigned")

    if signed:
        if len(a.pub_f_id) != 2 or not (a.pub_f_id.isascii() and a.pub_f_id.isalnum()) or a.pub_f_id != a.pub_f_id.upper():
            ap.error("--pub_f_id must be exactly 2 upper-case ASCII letters/digits, e.g. F1 or 1B")
        try:
            seed = bytes.fromhex(open(a.priv_f).read().strip())
            if len(seed) != 32:
                raise ValueError
            priv = Ed25519PrivateKey.from_private_bytes(seed)
        except (OSError, ValueError):
            sys.exit("Cannot read Priv_F from %s (expected 64 hex characters)" % a.priv_f)
        pub = priv.public_key()
        if os.name == "posix" and os.stat(a.priv_f).st_mode & 0o077:
            print("WARNING: %s is readable by other users; run: chmod 600 %s" % (a.priv_f, a.priv_f), file=sys.stderr)
    else:
        print("UNSIGNED mode: no --priv_f / --pub_f_id given. These QR codes carry no signature: for POC / bench "
              "testing only, a release app rejects them.\n", file=sys.stderr)

    try:
        lines = open(a.lines).read().splitlines()
    except OSError:
        sys.exit("Cannot read %s" % a.lines)

    os.makedirs(out_dir, exist_ok=True)
    seen, rows, errors, skipped = {}, [], 0, 0
    for n, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            uid, pub_d = parse_line(line)
        except ValueError as e:
            print("line %d: SKIPPED, %s" % (n, e), file=sys.stderr); errors += 1; continue
        uid_hex = uid.hex().upper()
        if uid_hex in seen:
            if seen[uid_hex] == pub_d:
                print("line %d: duplicate of %s, ignored" % (n, uid_hex)); skipped += 1
            else:
                print("line %d: UID %s appears with a DIFFERENT Pub_D, SKIPPED (check the device!)" % (n, uid_hex),
                      file=sys.stderr); errors += 1
            continue
        seen[uid_hex] = pub_d

        if signed:
            sig = priv.sign(uid + pub_d)       # Ed25519 over the 40 raw bytes UID || Pub_D
            try:
                pub.verify(sig, uid + pub_d)   # self-check before anything leaves this machine
            except InvalidSignature:
                sys.exit("Internal error: signature self-check failed")
            text = json.dumps({"UID": uid_hex, "PUB_D": pub_d.hex().upper(), "PUB_F_ID": a.pub_f_id,
                               "SIG": sig.hex().upper()}, separators=(",", ":"))
            caption = uid_hex
        else:
            sig = b""
            text = json.dumps({"UID": uid_hex, "PUB_D": pub_d.hex().upper()}, separators=(",", ":"))
            caption = uid_hex + " UNSIGNED"
        path = os.path.join(out_dir, uid_hex + ".png")
        if os.path.exists(path) and not a.force:
            print("line %d: %s exists, not overwritten (use --force)" % (n, path)); skipped += 1
        else:
            make_qr_image(text, caption).save(path)
            print("line %d: %s" % (n, path))
        rows.append((uid_hex, pub_d.hex().upper(), a.pub_f_id or "", sig.hex().upper(), text))

    if rows:
        with open(os.path.join(out_dir, "manifest.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["uid", "pub_d", "pub_f_id", "sig", "qr_text"])
            w.writerows(rows)
    print("\n%d device(s) %s, %d skipped/duplicate, %d rejected. Folder: %s"
          % (len(rows), "signed" if signed else "written UNSIGNED", skipped, errors, out_dir))
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()

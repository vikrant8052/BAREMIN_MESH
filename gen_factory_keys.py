#!/usr/bin/env python3
# Copyright (c) 2026 Vikrant More <vikrant8051@gmail.com>
# SPDX-License-Identifier: Apache-2.0
"""Generate the BAREMIN_MESH factory signing key pair (Ed25519): Priv_F and Pub_F, in two separate files.

  python3 gen_factory_keys.py                      # priv_f.hex + pub_f.hex
  python3 gen_factory_keys.py --pub_f_id F1 --out-dir keys

Each file holds one line of upper-case hex: Priv_F = 32-byte seed (64 hex chars), Pub_F = 32 bytes (64 hex chars).
Priv_F is the ONLY secret of the whole labelling scheme: run this on an offline machine, keep priv_f.hex
off every phone, server and repository, and back it up securely. Pub_F is not secret: it is entered in the
Android app's Settings together with its PUB_F_ID. The script refuses to overwrite existing key files.

Requires:  python3 -m pip install cryptography
"""
import argparse
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out-dir", default=".", help="directory for the two key files (default: current directory)")
    ap.add_argument("--priv-file", default="priv_f.hex", help="file name for Priv_F (default priv_f.hex)")
    ap.add_argument("--pub-file", default="pub_f.hex", help="file name for Pub_F (default pub_f.hex)")
    ap.add_argument("--pub_f_id", "--pub-f-id", "--key-id", dest="pub_f_id", default="F1",
                    help="PUB_F_ID: 2-character id of this key, entered in the Android app next to Pub_F (default F1)")
    a = ap.parse_args()

    if len(a.pub_f_id) != 2 or not (a.pub_f_id.isascii() and a.pub_f_id.isalnum()) or a.pub_f_id != a.pub_f_id.upper():
        ap.error("--pub_f_id must be exactly 2 upper-case ASCII letters/digits, e.g. F1 or 1B")

    os.makedirs(a.out_dir, exist_ok=True)
    priv_path = os.path.join(a.out_dir, a.priv_file)
    pub_path = os.path.join(a.out_dir, a.pub_file)
    for p in (priv_path, pub_path):
        if os.path.exists(p):
            sys.exit("Refusing to overwrite existing file: %s" % p)

    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    # Priv_F: created with mode 0600 from the start, so it is never world-readable, not even briefly.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(priv.hex().upper() + "\n")
    with open(pub_path, "x") as f:
        f.write(pub.hex().upper() + "\n")

    print("Priv_F written to %s  (SECRET: offline machine / HSM only, never on a phone or server)" % priv_path)
    print("Pub_F  written to %s  (public: embed in the Android app)" % pub_path)
    print()
    print("Enter these two values in the Android app's Settings:")
    print("PUB_F_ID : %s" % a.pub_f_id)
    print("PUB_F    : %s" % pub.hex().upper())


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# Copyright (c) 2026 Vikrant More <vikrant8051@gmail.com>
# SPDX-License-Identifier: Apache-2.0
"""Verify a BAREMIN_MESH signed QR code image against the factory public key Pub_F.

  python3 verify_qr.py --image qr_code_signed/1FC80CB157082359.png --pub_f pub_f.hex
  python3 verify_qr.py --image qr_code_signed/ --pub_f A8BF0FA7...BA5F --pub_f_id F1

--image   a QR image (png/jpg/bmp/webp), or a folder: every image in it is checked
--pub_f   the factory public key: 64 hex characters, or the name of a file that contains them (e.g. pub_f.hex)
--pub_f_id (optional) the 2-character PUB_F_ID you expect; if given, a QR carrying a different id is rejected

The QR must hold  {"UID":"<16 hex>","PUB_D":"<64 hex>","PUB_F_ID":"<2 chars>","SIG":"<128 hex>"}.
The script applies the same rules as the Android app: all four fields present with exact lengths and valid hex (extra
fields are ignored, duplicate keys are rejected), then Ed25519 is verified over the 40 raw bytes UID || PUB_D.
A QR without SIG and PUB_F_ID (unsigned POC code) is reported as NOT VERIFIED.

Exit code: 0 if every image is VERIFIED, 1 otherwise, 2 for a usage problem.

Requires:  python3 -m pip install cryptography opencv-python-headless numpy
Optional:  python3 -m pip install pyzbar   (Linux also needs: sudo apt install libzbar0), used as a fallback decoder
"""
import argparse
import json
import os
import re
import sys

import numpy as np
import cv2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:                                   # optional second decoder
    from pyzbar.pyzbar import decode as zbar_decode
    from PIL import Image
except Exception:                      # missing package or missing libzbar
    zbar_decode = None

IMAGE_EXT = (".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff")
HEX = re.compile(r"^[0-9A-Fa-f]+$")


def load_pub_f(arg: str) -> bytes:
    text = arg.strip()
    if os.path.isfile(text):
        text = open(text).read().strip()
    if len(text) != 64 or not HEX.match(text):
        sys.exit("--pub_f must be exactly 64 hex characters (32 bytes), or a file containing them")
    return bytes.fromhex(text)


def read_image(path: str):
    data = np.fromfile(path, dtype=np.uint8)          # works with any path characters
    return cv2.imdecode(data, cv2.IMREAD_COLOR)


def _variants(img):
    """The image as is, then padded / upscaled / thresholded versions: helps with small or photographed codes."""
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    padded = cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    yield img
    yield padded
    for f in (2, 3):
        yield cv2.resize(padded, None, fx=f, fy=f, interpolation=cv2.INTER_NEAREST)
    yield cv2.adaptiveThreshold(padded, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 41, 10)
    big = cv2.resize(padded, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
    yield cv2.threshold(big, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]


def decode_qr(img):
    """Return the QR text, or None if no QR could be decoded."""
    detectors = []
    if hasattr(cv2, "QRCodeDetectorAruco"):
        detectors.append(cv2.QRCodeDetectorAruco())
    detectors.append(cv2.QRCodeDetector())
    for v in _variants(img):
        for det in detectors:
            try:
                text, _, _ = det.detectAndDecode(v)
            except cv2.error:
                continue
            if text:
                return text
        if zbar_decode is not None:
            try:
                res = zbar_decode(Image.fromarray(v))
            except Exception:
                res = []
            for r in res:
                if r.type == "QRCODE" and r.data:
                    return r.data.decode("utf-8", "replace")
    return None


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key %r" % k)
        d[k] = v
    return d


def check(text: str, pub_f: bytes, want_id):
    """Return (verified, message, details dict)."""
    try:
        obj = json.loads(text, object_pairs_hook=_no_dupes)
    except ValueError as e:
        return False, "QR is not valid JSON (%s)" % e, {}
    if not isinstance(obj, dict):
        return False, "QR JSON is not an object", {}
    has_sig, has_id = "SIG" in obj, "PUB_F_ID" in obj
    if "UID" not in obj or "PUB_D" not in obj:
        return False, "QR is missing UID or PUB_D", {}
    if not has_sig and not has_id:
        return False, "UNSIGNED QR (no SIG / PUB_F_ID): cannot be verified", {}
    if has_sig != has_id:
        return False, "QR has only one of SIG / PUB_F_ID (malformed)", {}
    for k, n in (("UID", 16), ("PUB_D", 64), ("SIG", 128)):
        v = obj[k]
        if not isinstance(v, str) or len(v) != n or not HEX.match(v):
            return False, "%s must be %d hex characters" % (k, n), {}
    fid = obj["PUB_F_ID"]
    if not isinstance(fid, str) or len(fid) != 2 or not fid.isascii():
        return False, "PUB_F_ID must be exactly 2 ASCII characters", {}
    info = {"UID": obj["UID"].upper(), "PUB_D": obj["PUB_D"].upper(), "PUB_F_ID": fid}
    if want_id is not None and fid != want_id:
        return False, "PUB_F_ID in QR is %r but %r was expected" % (fid, want_id), info
    try:
        Ed25519PublicKey.from_public_bytes(pub_f).verify(
            bytes.fromhex(obj["SIG"]), bytes.fromhex(obj["UID"]) + bytes.fromhex(obj["PUB_D"]))
    except InvalidSignature:
        return False, "signature does NOT match this Pub_F (wrong key, or QR altered)", info
    return True, "signature is valid", info


def list_images(path):
    if os.path.isdir(path):
        return sorted(os.path.join(path, f) for f in os.listdir(path) if f.lower().endswith(IMAGE_EXT))
    return [path]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", required=True, help="QR image file, or a folder of images")
    ap.add_argument("--pub_f", required=True, help="Pub_F: 64 hex characters, or a file containing them")
    ap.add_argument("--pub_f_id", default=None, help="expected PUB_F_ID (2 characters), optional")
    a = ap.parse_args()

    if a.pub_f_id is not None and (len(a.pub_f_id) != 2 or not a.pub_f_id.isascii()):
        ap.error("--pub_f_id must be exactly 2 ASCII characters")
    if not os.path.exists(a.image):
        ap.error("--image not found: %s" % a.image)
    pub_f = load_pub_f(a.pub_f)
    files = list_images(a.image)
    if not files:
        ap.error("no image files found in %s" % a.image)

    ok_count = 0
    for path in files:
        img = read_image(path)
        if img is None:
            print("NOT VERIFIED  %s\n    cannot read the image file" % path); continue
        text = decode_qr(img)
        if text is None:
            print("NOT VERIFIED  %s\n    no QR code could be decoded (blurry, cropped or not a QR)" % path); continue
        ok, msg, info = check(text, pub_f, a.pub_f_id)
        print("%s  %s" % ("VERIFIED    " if ok else "NOT VERIFIED", path))
        print("    " + msg)
        if info:
            print("    UID %s   PUB_F_ID %s" % (info["UID"], info["PUB_F_ID"]))
            print("    PUB_D %s" % info["PUB_D"])
        ok_count += ok

    if len(files) > 1:
        print("\n%d of %d verified" % (ok_count, len(files)))
    sys.exit(0 if ok_count == len(files) else 1)


if __name__ == "__main__":
    main()

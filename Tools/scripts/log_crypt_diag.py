#!/usr/bin/env python3
"""
Diagnose an encrypted ArduPilot log that does not decrypt.

Checks:
 1. does the private key belong to the public key built into the firmware?
 2. which AES-CTR variant produced the file? A DataFlash log always starts
    with the bytes A3 95 (message header), so the first keystream block
    is known and can be compared with candidate variants (byte order of key,
    IV and data words), as produced by a mis-configured CRYP unit.

Usage:
  python3 Tools/scripts/log_crypt_diag.py --key log_encryption_private.key LOG.BIN
"""
import argparse
import hashlib
import os
import re
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PUBKEY_H = os.path.join(ROOT, "libraries", "AP_Logger", "AP_Logger_Crypt_pubkey.h")
KNOWN = bytes([0xA3, 0x95])


def swap32(b: bytes) -> bytes:
    return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def aes_block(key: bytes, block: bytes) -> bytes:
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--key", required=True)
    p.add_argument("log")
    args = p.parse_args()

    with open(args.key) as f:
        sk = X25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip()))
    my_pk = sk.public_key().public_bytes_raw()
    print("public key of your private key : %s" % my_pk.hex())

    if os.path.exists(PUBKEY_H):
        txt = open(PUBKEY_H).read()
        vals = re.findall(r"0x([0-9a-fA-F]{2})", txt)
        if len(vals) == 32:
            fw_pk = bytes(int(v, 16) for v in vals)
            print("public key in AP_Logger_Crypt_pubkey.h: %s" % fw_pk.hex())
            print("  -> %s" % ("MATCH" if fw_pk == my_pk else
                               "DIFFERENT: firmware was built with another key (or rebuild after keygen)"))
    else:
        print("(AP_Logger_Crypt_pubkey.h not found, skipping that check)")

    data = open(args.log, "rb").read()
    if data[:4] != b"APLE":
        print("file has no APLE header")
        return 1
    print("header: version=%u alg=%u size=%u bytes" % (data[4], data[5], len(data)))
    eph_pk, nonce = data[8:40], data[40:52]
    ct = data[64:80]
    if len(ct) < 16:
        print("log too short")
        return 1

    shared = sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
    key = hashlib.blake2b(shared + eph_pk + my_pk, digest_size=32).digest()
    iv = nonce + b"\x00\x00\x00\x00"

    print("\nfirst 16 ciphertext bytes: %s" % ct.hex(" "))
    found = False
    for kname, k in (("key normal", key), ("key words swapped", swap32(key))):
        for iname, v in (("iv normal", iv), ("iv words swapped", swap32(iv))):
            ks = aes_block(k, v)
            for oname, o in (("data normal", ks), ("data words swapped", swap32(ks))):
                pt = bytes(a ^ b for a, b in zip(ct, o))
                hit = pt[:2] == KNOWN
                found |= hit
                print("%-3s %-18s %-17s %-19s -> %s" % ("OK" if hit else "", kname, iname, oname, pt.hex(" ")))
    print()
    if found:
        print("A variant marked OK matches: the key is right. If it is not the first line")
        print("(all 'normal'), the CRYP byte order differs from standard AES-CTR.")
    else:
        print("No variant matches: most likely the firmware used a different public key")
        print("than the one belonging to this private key (see the check at the top).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

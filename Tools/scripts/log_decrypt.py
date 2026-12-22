#!/usr/bin/env python3
"""
Decrypt ArduPilot log files written with AP_LOGGER_FILE_ENCRYPTION_ENABLED.

Usage:
  python3 Tools/scripts/log_decrypt.py --key log_encryption_private.key 00000012.BIN [more.BIN ...]

Each input is written next to it as <name>.decrypted.BIN (or into --outdir),
ready for Mission Planner, MAVExplorer or pymavlink.
"""
import argparse
import hashlib
import os
import struct
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HDR_LEN = 64
MAGIC = b"APLE"
ALG_AES256_CTR = 2


def decrypt_file(sk: X25519PrivateKey, src: str, dst: str) -> None:
    with open(src, "rb") as f:
        data = f.read()
    if len(data) < HDR_LEN or data[:4] != MAGIC:
        raise ValueError("not an encrypted ArduPilot log (missing APLE header)")
    version, alg = struct.unpack_from("<BB", data, 4)
    if version != 1:
        raise ValueError("unsupported header version %u" % version)
    if alg != ALG_AES256_CTR:
        raise ValueError("unsupported algorithm %u" % alg)
    eph_pk = data[8:40]
    nonce = data[40:52]

    my_pk = sk.public_key().public_bytes_raw()
    shared = sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
    key = hashlib.blake2b(shared + eph_pk + my_pk, digest_size=32).digest()

    body = data[HDR_LEN:]
    if len(body) >= (1 << 32) * 16:
        raise ValueError("log too large for a 32 bit CTR counter")
    # the firmware increments only the low 32 bits of the counter; this
    # matches a full 128 bit CTR as long as the counter does not wrap,
    # which the check above guarantees
    dec = Cipher(algorithms.AES(key), modes.CTR(nonce + b"\x00\x00\x00\x00")).decryptor()
    plain = dec.update(body) + dec.finalize()
    with open(dst, "wb") as f:
        f.write(plain)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--key", required=True, help="private key file from log_encrypt_keygen.py")
    p.add_argument("--outdir", help="directory for the decrypted logs")
    p.add_argument("logs", nargs="+")
    args = p.parse_args()

    with open(args.key) as f:
        sk = X25519PrivateKey.from_private_bytes(bytes.fromhex(f.read().strip()))

    failed = 0
    for src in args.logs:
        base = os.path.splitext(os.path.basename(src))[0] + ".decrypted.BIN"
        dst = os.path.join(args.outdir or os.path.dirname(os.path.abspath(src)), base)
        try:
            decrypt_file(sk, src, dst)
        except (OSError, ValueError) as e:
            print("%s: %s" % (src, e), file=sys.stderr)
            failed += 1
            continue
        print("%s -> %s" % (src, dst))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

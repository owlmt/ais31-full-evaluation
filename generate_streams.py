#!/usr/bin/env python3
"""
generate_streams.py  --  Two streams for AIS 31 Tirn evaluation.
We generate enough bytes for one full Tirn run + retry window (2 * 255,000 bytes).
"""
from __future__ import annotations
import os, argparse
from Crypto.Cipher import AES

# Public, printed key. The adversary in the threat model owns this.
KEY = b"DEMO-256-BIT-PUBLIC-KEY-FOR-AIS3"   # 32 bytes
NONCE = b"AIS31DEM"                          # 8 bytes

def aes_ctr_keystream(key: bytes, nonce: bytes, nbytes: int) -> bytes:
    return AES.new(key, AES.MODE_CTR, nonce=nonce).encrypt(b"\x00" * nbytes)

def main():
    ap = argparse.ArgumentParser()
    # 2 * (2,040,000 bits / 8) = 510,000 bytes. Round up for safety.
    ap.add_argument("--bytes", type=int, default=600_000)
    args = ap.parse_args()
    with open("streamA_real.bin", "wb") as f: f.write(os.urandom(args.bytes))
    with open("streamB_predictable.bin","wb") as f:
        f.write(aes_ctr_keystream(KEY, NONCE, args.bytes))
    print(f"wrote {args.bytes:,} bytes each")
    print(f"  Stream A: /dev/urandom (real OS CSPRNG)")
    print(f"  Stream B: AES-256-CTR(KEY={KEY!r}, NONCE={NONCE!r})  -- PUBLIC KEY")
    print(f"  Total bits per stream: {args.bytes*8:,}")
    print(f"  Tirn battery needs 2,040,000 bits per run (255,000 bytes); we have headroom.")

if __name__ == "__main__":
    main()

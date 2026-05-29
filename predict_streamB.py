#!/usr/bin/env python3
"""
predict_streamB.py  --  Prove Stream B is reproducible byte-for-byte from KEY+NONCE.

This is the property that the AIS 31 Tirn predictor-based tests (TIRN(3),
TIRN(4)) cannot detect from the output alone, because AES is a sound cipher.
The predictability lives in the seed; the tests look at the bits.
"""
from Crypto.Cipher import AES

KEY = b"DEMO-256-BIT-PUBLIC-KEY-FOR-AIS3"
NONCE = b"AIS31DEM"

def aes_ctr_keystream(key, nonce, nbytes):
    return AES.new(key, AES.MODE_CTR, nonce=nonce).encrypt(b"\x00" * nbytes)

if __name__ == "__main__":
    actual = open("streamB_predictable.bin", "rb").read(4096)
    predicted = aes_ctr_keystream(KEY, NONCE, len(actual))
    print(f"Stream B  -- reproduced from public KEY+NONCE: {predicted == actual}")
    print(f"            (first 4096 bytes; same construction yields ALL bytes)")
    try:
        ra = open("streamA_real.bin", "rb").read(4096)
        print(f"Stream A  -- same prediction matches (expected False): {predicted == ra}")
    except FileNotFoundError:
        pass

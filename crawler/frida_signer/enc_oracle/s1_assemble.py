#!/usr/bin/env python3
"""
s1_assemble.py - the COMPLETE structure of the x-cp-s `s1` token, in pure Python.

`s1 = SHA256(M)`, and M (the 70-byte buffer the native code hashes) is now fully
mapped:

    M = enc(A)[32]  ‖  seam[6]  ‖  enc(B)[32]

    seam = bytes([ enc(B)[2], enc(B)[2] ^ 0x07 ])  +  crc32_le( enc(A) ‖ enc(B) )

where
    A = enc_input_A(path, c3)      # pure Python  (see enc_input.py)   ✅
    B = enc_input_B(partial)       # pure Python  (see enc_input.py)   ✅
    enc(...) = the in-place byte cipher in libcdssdk.so                ⬅ only
                                                                          unported
                                                                          piece

Everything except `enc` itself is reproduced here with no device:
  * both enc INPUTS A and B (enc_input.py, verified byte-exact);
  * the 6-byte seam — decoded from the native assembly at +0x127cb0..+0x127d08
    and verified 6/6:  2 bytes are enc(B)[2] and enc(B)[2]^0x07, the other 4 are
    the little-endian CRC-32 of enc(A)‖enc(B);
  * the final SHA-256.

So `s1` is fully determined by **public request data + the `enc` transform**:
there is no device key and no device-side randomness in the chain. The one
remaining computational blocker for a 100%-offline s1 is porting `enc`'s
data-dependent tail (its 10-round straight-line prefix is already ported in
enc_prefix.py; the ~2400-write tail is characterised in ROUNDS.md).

`assemble_s1` takes `enc` as a callback so it works TODAY with the device oracle
(cp_lib.Signer().enc) and will work unchanged with a pure-Python `enc` once that
is ported. Note A and B are produced by two different native enc *variants*
(dispatch arg w2=3 for A, w2=7 for B), so a full port needs both.
"""
import hashlib
import os
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enc_input import enc_input_A, enc_input_B  # noqa: E402


def _crc32_le(data: bytes) -> bytes:
    return zlib.crc32(data).to_bytes(4, "little")


def build_seam(encA_out: bytes, encB_out: bytes) -> bytes:
    """The 6-byte seam M[32:38], purely from the two enc outputs."""
    v = encB_out[2]
    return bytes([v, v ^ 0x07]) + _crc32_le(encA_out + encB_out)


def assemble_M(encA_out: bytes, encB_out: bytes) -> bytes:
    """The 70-byte buffer M = enc(A) ‖ seam ‖ enc(B)."""
    if len(encA_out) != 32 or len(encB_out) != 32:
        raise ValueError("enc outputs must be 32 bytes each")
    return encA_out + build_seam(encA_out, encB_out) + encB_out


def assemble_s1(path: str, c3, partial: str, enc_A, enc_B) -> bytes:
    """Full s1 from public request data.

    enc_A, enc_B : callables  bytes(32) -> bytes(32)  applying the native `enc`
                   to inputs A and B respectively (device oracle today; a
                   pure-Python port later). They are separate because A and B use
                   different native enc variants.
    """
    a = enc_A(enc_input_A(path, c3))
    b = enc_B(enc_input_B(partial))
    return hashlib.sha256(assemble_M(a, b)).digest()


# --------------------------------------------------------------- self-test
# Captured live: enc OUTPUTS (device) + the resulting s1. enc outputs are
# low-entropy transform results and the hash is one-way: no device identifiers.
_VECTORS = [
    # (encA_out, encB_out, expected s1)
    ("69696969696969697a7a7a7a7a7a06060606060606067a7a7a06060606060606",
     "060606060606060606060606060606060606060606060606067f7f7f7f7f7f7f",
     "2c35be4fbaeb31369be93393700fa8b638db04fce3d1188e806c101c73791f57"),
]


def _selftest() -> bool:
    ok = 0
    for a_hex, b_hex, exp in _VECTORS:
        a, b = bytes.fromhex(a_hex), bytes.fromhex(b_hex)
        got = hashlib.sha256(assemble_M(a, b)).hexdigest()
        if got == exp:
            ok += 1
        else:
            print(f"  MISMATCH\n    M   ={assemble_M(a,b).hex()}\n    exp ={exp}\n    got ={got}")
    print(f"s1_assemble self-test: {ok}/{len(_VECTORS)} "
          f"(seam + CRC32 + SHA256 reconstruct s1 from enc outputs)")
    return ok == len(_VECTORS)


if __name__ == "__main__":
    import sys
    sys.exit(0 if _selftest() else 1)

"""Independent known-answer values for lockbox-core's format.

Written against the layout documented in src/header.rs, src/file.rs and
src/names.rs, with Python's `cryptography` package (Argon2id, HKDF, HMAC,
AES-SIV, ChaCha20-Poly1305) and a small HChaCha20 for XChaCha20. It shares
no code with the Rust crate, so matching outputs show both follow the spec.

Run: python3 crates/lockbox-core/tests/kat/generate.py
The values it prints are pinned in src/kat.rs.
"""

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

B32 = "abcdefghijklmnopqrstuvwxyz234567"


def b32(data: bytes) -> str:
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(B32[int(bits[i : i + 5], 2)] for i in range(0, len(bits), 5))


def seq(start: int, n: int) -> bytes:
    return bytes((start + i) & 0xFF for i in range(n))


def hkdf(ikm: bytes, info: bytes, n: int, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=n, salt=salt, info=info).derive(ikm)


def rotl(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    s = list(struct.unpack("<4I", b"expand 32-byte k"))
    s += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotl(s[b] ^ s[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xchacha_seal(key: bytes, nonce24: bytes, plain: bytes, aad: bytes) -> bytes:
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\0" * 4 + nonce24[16:], plain, aad)


# HChaCha20 test vector, draft-irtf-cfrg-xchacha-03 section 2.2.1.
assert hchacha20(
    bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")
).hex() == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"

# Argon2id test vector, RFC 9106 section 5.3.
rfc = Argon2id(
    salt=b"\x02" * 16, length=32, iterations=3, lanes=4, memory_cost=32,
    secret=b"\x03" * 8, ad=b"\x04" * 12,
).derive(b"\x01" * 32)
assert rfc.hex() == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

# ---- Fixed inputs (must match src/kat.rs) ----
VAULT_KEY = seq(0x00, 32)
PASSWORD = b"correct horse battery staple"
SALT = seq(0xA0, 16)
VAULT_ID = seq(0x30, 16)
PW_NONCE = seq(0x50, 24)
RC_NONCE = seq(0x70, 24)
RECOVERY = b"\x7f" * 32
M, T, P = 64 * 1024, 3, 4
FILE_ID = seq(0x90, 16)
CHUNK_NONCE = seq(0xB0, 24)
CHUNK_PLAIN = b"Lockbox known-answer test"
DIR_ID = b"\x22" * 16
NAME = "Taxes 2026.pdf"

# ---- Vault header ----
kek = Argon2id(salt=SALT, length=32, iterations=T, lanes=P, memory_cost=M).derive(PASSWORD)
print("password_key  ", kek.hex())

fixed = b"LBXVAULT" + struct.pack("<H", 1) + VAULT_ID
kdf_part = bytes([1]) + struct.pack("<III", M, T, P) + SALT
pw_slot = xchacha_seal(kek, PW_NONCE, VAULT_KEY, b"lockbox v1 password slot" + fixed + kdf_part)
rc_kek = hkdf(RECOVERY, b"lockbox v1 recovery wrap", 32, salt=VAULT_ID)
rc_slot = xchacha_seal(rc_kek, RC_NONCE, VAULT_KEY, b"lockbox v1 recovery slot" + fixed)
body = fixed + kdf_part + PW_NONCE + pw_slot + RC_NONCE + rc_slot
mac_key = hkdf(VAULT_KEY, b"lockbox v1 header mac", 32)
header = body + hmac.new(mac_key, body, hashlib.sha256).digest()
assert len(header) == 231
print("header        ", header.hex())

# ---- File chunks ----
file_key = hkdf(VAULT_KEY, b"lockbox v1 file" + FILE_ID, 32)
print("file_key      ", file_key.hex())
file_header = b"LBXF" + struct.pack("<H", 1) + FILE_ID


def chunk(index: int, last: bool, plain: bytes) -> bytes:
    aad = file_header + struct.pack("<Q", index) + bytes([int(last)])
    return CHUNK_NONCE + xchacha_seal(file_key, CHUNK_NONCE, plain, aad)


print("chunk_last    ", chunk(0, True, CHUNK_PLAIN).hex())
full = bytes(i % 251 for i in range(64 * 1024))
print("chunk_full_sha", hashlib.sha256(chunk(5, False, full)).hexdigest())

# ---- Names ----
names_key = hkdf(VAULT_KEY, b"lockbox v1 names", 64)
print("name          ", b32(AESSIV(names_key).encrypt(NAME.encode(), [DIR_ID])))
dir_key = hkdf(VAULT_KEY, b"lockbox v1 dir paths", 32)
print("root_dir      ", b32(hmac.new(dir_key, b"\0" * 16, hashlib.sha256).digest()[:20]))
print("dir_22        ", b32(hmac.new(dir_key, DIR_ID, hashlib.sha256).digest()[:20]))

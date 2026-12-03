"""Cryptographic primitives used by the game protocol.

MT19937-64 key streams, XOR, .NET ``System.Random`` (client key), RSA PKCS#1 v1.5
and the Ec2b transform that turns the gateway's ``client_secret_key`` into a
64-bit initial XOR seed.
"""

from __future__ import annotations

import base64
import json
import struct
import xml.etree.ElementTree as ET
from functools import lru_cache
from pathlib import Path

from .paths import ASSETS_DIR

MASK64 = (1 << 64) - 1
_EC2B_FINAL_XOR = 0xCEAC3B5A867837AC


class MT19937_64:
    """Bit-exact port of C++ ``std::mt19937_64``."""

    def __init__(self, seed: int) -> None:
        self.state = [seed & MASK64]
        for i in range(1, 312):
            prev = self.state[-1]
            self.state.append((6364136223846793005 * (prev ^ (prev >> 62)) + i) & MASK64)
        self.index = 312

    def next_u64(self) -> int:
        if self.index == 312:
            for i in range(312):
                x = (self.state[i] & 0xFFFFFFFF80000000) | (self.state[(i + 1) % 312] & 0x7FFFFFFF)
                mixed = (x >> 1) ^ (0xB5026F5AA96619E9 if x & 1 else 0)
                self.state[i] = self.state[(i + 156) % 312] ^ mixed
            self.index = 0
        x = self.state[self.index]
        self.index += 1
        x ^= (x >> 29) & 0x5555555555555555
        x ^= (x << 17) & 0x71D67FFFEDA60000
        x ^= (x << 37) & 0xFFF7EEE000000000
        x ^= x >> 43
        return x & MASK64


def xor_pad(seed: int, *, session: bool) -> bytes:
    """4096-byte XOR key stream (initial stream little-endian, session stream big-endian)."""
    mt = MT19937_64(seed)
    byteorder = "big" if session else "little"
    return b"".join(mt.next_u64().to_bytes(8, byteorder) for _ in range(512))


def xor_bytes(data: bytes, pad: bytes) -> bytes:
    if not pad:
        raise ValueError("empty XOR pad")
    pad_len = len(pad)
    if len(data) <= pad_len:
        return bytes(a ^ b for a, b in zip(data, pad))
    out = bytearray(len(data))
    mv = memoryview(data)
    for start in range(0, len(data), pad_len):
        chunk = mv[start : start + pad_len]
        out[start : start + len(chunk)] = bytes(a ^ b for a, b in zip(chunk, pad))
    return bytes(out)


def client_random_key(unix_seconds: int) -> int:
    """Reproduce the client key from .NET ``System.Random(DateTime.UtcNow seconds)``."""
    raw = (int(unix_seconds) + 62_135_596_800) & 0xFFFFFFFF
    seed = raw if raw < 0x80000000 else raw - 0x100000000
    m_big = 0x7FFFFFFF
    subtraction = m_big if seed == -0x80000000 else abs(seed)
    values = [0] * 56
    mj = 161803398 - subtraction
    values[55] = mj
    mk = 1
    for i in range(1, 55):
        ii = (21 * i) % 55
        values[ii] = mk
        mk = mj - mk
        if mk < 0:
            mk += m_big
        mj = values[ii]
    for _ in range(4):
        for i in range(1, 56):
            values[i] -= values[1 + (i + 30) % 55]
            if values[i] < 0:
                values[i] += m_big
    sample = values[1] - values[22]
    if sample == m_big:
        sample -= 1
    if sample < 0:
        sample += m_big
    next_value = int((float(sample) * (1.0 / float(m_big))) * float(m_big))
    return ((next_value & 0xFFFFFFFF) << 32) | raw


RsaKey = tuple[int, int, int]  # (modulus, private exponent, size in bytes)


@lru_cache(maxsize=4)
def load_rsa_private_key(path: Path = ASSETS_DIR / "client_key.xml") -> RsaKey:
    root = ET.parse(path).getroot()
    modulus = root.findtext("Modulus")
    exponent = root.findtext("D")
    if not modulus or not exponent:
        raise ValueError("RSA XML is missing Modulus or D")
    n = int.from_bytes(base64.b64decode("".join(modulus.split()), validate=True), "big")
    d = int.from_bytes(base64.b64decode("".join(exponent.split()), validate=True), "big")
    return n, d, (n.bit_length() + 7) // 8


def rsa_decrypt_block(ciphertext: bytes, key: RsaKey) -> bytes:
    n, d, size = key
    if len(ciphertext) != size:
        raise ValueError("RSA ciphertext length does not match the key")
    c = int.from_bytes(ciphertext, "big")
    if c >= n:
        raise ValueError("RSA ciphertext out of range")
    block = pow(c, d, n).to_bytes(size, "big")
    if block[:2] != b"\x00\x02":
        raise ValueError("invalid RSA PKCS#1 v1.5 padding")
    end = block.find(b"\x00", 2)
    if end < 10:
        raise ValueError("RSA padding too short")
    return block[end + 1 :]


def rsa_decrypt_multi(ciphertext: bytes, key: RsaKey) -> bytes:
    size = key[2]
    if not ciphertext or len(ciphertext) % size != 0:
        raise ValueError("invalid multi-block RSA ciphertext length")
    return b"".join(rsa_decrypt_block(ciphertext[i : i + size], key) for i in range(0, len(ciphertext), size))


@lru_cache(maxsize=1)
def _ec2b_tables() -> dict[str, list[int]]:
    return json.loads((ASSETS_DIR / "ec2b_tables.json").read_text(encoding="utf-8"))


def derive_ec2b_seed(data: bytes) -> int:
    """Derive the 64-bit initial XOR seed from an Ec2b blob (gateway ``client_secret_key``)."""
    if len(data) < 28 or data[:4] != b"Ec2b":
        raise ValueError("bad Ec2b magic or length")
    key_size = struct.unpack_from("<I", data, 4)[0]
    if key_size != 16:
        raise ValueError("bad Ec2b key size")
    payload_offset = 8 + key_size
    seed_size = struct.unpack_from("<I", data, payload_offset)[0]
    if seed_size != 2048 or len(data) < payload_offset + 4 + seed_size:
        raise ValueError("bad Ec2b payload size")

    tables = _ec2b_tables()
    round_keys, sbox, shift = tables["roundKeys"], tables["sboxInv"], tables["shiftRowsInv"]
    g9, g11, g13, g14 = (tables[k] for k in ("G9", "G11", "G13", "G14"))

    chip = [data[8 + i] ^ round_keys[i] for i in range(16)]
    for rnd in range(1, 10):
        temp = [sbox[x] for x in chip]
        chip = [temp[shift[i]] for i in range(16)]
        for col in range(0, 16, 4):
            a0, a1, a2, a3 = chip[col : col + 4]
            chip[col : col + 4] = [
                g14[a0] ^ g9[a3] ^ g13[a2] ^ g11[a1],
                g14[a1] ^ g9[a0] ^ g13[a3] ^ g11[a2],
                g14[a2] ^ g9[a1] ^ g13[a0] ^ g11[a3],
                g14[a3] ^ g9[a2] ^ g13[a1] ^ g11[a0],
            ]
        chip = [chip[i] ^ round_keys[rnd * 16 + i] for i in range(16)]
    temp = [sbox[x] for x in chip]
    chip = [temp[shift[i]] ^ round_keys[160 + i] ^ tables["keyXORPadTable"][i] for i in range(16)]

    payload = data[payload_offset + 4 : payload_offset + 4 + seed_size]
    value = 0xFFFFFFFFFFFFFFFF
    for (word,) in struct.iter_unpack("<Q", payload):
        value ^= word
    value ^= int.from_bytes(bytes(chip[:8]), "little")
    value ^= int.from_bytes(bytes(chip[8:]), "little")
    return value ^ _EC2B_FINAL_XOR

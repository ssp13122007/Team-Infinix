"""
Real cryptographic primitives for Ghost Paper:
- GF(256) Shamir's Secret Sharing (3-of-5 threshold)
- Ed25519 digital signatures for the 108-byte offline release token
- HKDF-SHA256 center key derivation
- AES-256-GCM authenticated encryption for each center's 90-question paper
- SHA-256 Merkle Tree for tamper-evident paper assignment logs
"""
import base64
import hashlib
import os
import struct
import time
from typing import Dict, List, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# =============================================================================
# GF(256) Arithmetic (AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 = 0x11B)
# =============================================================================
_EXP = [0] * 512
_LOG = [0] * 256


def _init_gf256() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x = (x << 1) ^ x
        if x & 0x100:
            x ^= 0x11B
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init_gf256()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError("GF(256) division by zero")
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def shamir_split(secret: bytes, threshold: int = 3, shares: int = 5) -> List[Tuple[int, bytes]]:
    """Split a secret byte string into `shares` shares with `threshold` required to reconstruct."""
    if not (2 <= threshold <= shares <= 255):
        raise ValueError("Invalid Shamir parameters")
    out = [bytearray(len(secret)) for _ in range(shares)]
    for byte_idx, s_byte in enumerate(secret):
        coeffs = [s_byte] + list(os.urandom(threshold - 1))
        for share_i in range(shares):
            x = share_i + 1
            y = 0
            x_pow = 1
            for c in coeffs:
                y ^= _gf_mul(c, x_pow)
                x_pow = _gf_mul(x_pow, x)
            out[share_i][byte_idx] = y
    return [(i + 1, bytes(out[i])) for i in range(shares)]


def shamir_reconstruct(share_pairs: List[Tuple[int, bytes]]) -> bytes:
    """Reconstruct the secret from `k >= threshold` (x, share_bytes) pairs using Lagrange interpolation at x=0."""
    if len(share_pairs) < 2:
        raise ValueError("Need at least 2 shares to reconstruct")
    length = len(share_pairs[0][1])
    secret = bytearray(length)
    xs = [p[0] for p in share_pairs]
    for byte_idx in range(length):
        val = 0
        for i, (xi, yi_bytes) in enumerate(share_pairs):
            yi = yi_bytes[byte_idx]
            num = 1
            den = 1
            for j, xj in enumerate(xs):
                if i == j:
                    continue
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
            lagrange = _gf_div(num, den)
            val ^= _gf_mul(yi, lagrange)
        secret[byte_idx] = val
    return bytes(secret)


# =============================================================================
# SHA-256, HKDF-SHA256, AES-256-GCM
# =============================================================================
def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def derive_center_aes_key(
    master_secret: bytes,
    center_credential: str,
    center_id: str,
    exam_id: str,
    time_secret: bytes = b"",
) -> bytes:
    """Derive a center-specific 256-bit AES key using HKDF-SHA256 over (m || s_T || credential)."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=f"{exam_id}|{center_id}".encode("utf-8"),
        info=b"ghost-paper-center-key-v1",
    )
    ikm = master_secret + time_secret + center_credential.encode("utf-8")
    return hkdf.derive(ikm)


def encrypt_paper_aes_gcm(key: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    """Encrypt paper JSON with AES-256-GCM. Returns (nonce_12B, ciphertext_with_tag)."""
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_paper_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt paper JSON with AES-256-GCM. Raises InvalidTag if key or ciphertext is wrong."""
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


# =============================================================================
# Ed25519 & 108-Byte Offline Release Token (<= 200 bytes limit)
# Frame layout (exact 108 bytes raw, 144 chars Base64):
#   [0..3]    4B ExamID ASCII
#   [4..7]    4B ValidFrom uint32 big-endian
#   [8..11]   4B ValidUntil uint32 big-endian
#   [12..43]  32B Reconstructed Master Release Secret
#   [44..107] 64B Ed25519 Signature over bytes[0..44] + MerkleRoot
# =============================================================================
def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv_raw, pub_raw


def mint_offline_release_token(
    exam_id: str,
    master_secret: bytes,
    merkle_root_hex: str,
    ed25519_priv_raw: bytes,
    valid_seconds: int = 10800,
    time_secret: bytes = b"",
) -> Tuple[str, int]:
    if len(master_secret) != 32:
        raise ValueError("Master secret must be 32 bytes")
    if time_secret and len(time_secret) != 32:
        raise ValueError("Time secret s_T must be 32 bytes")
    exam_bytes = exam_id.encode("ascii")[:4].ljust(4, b" ")
    now = int(time.time())
    header = exam_bytes + struct.pack(">II", now - 60, now + valid_seconds) + master_secret + time_secret

    priv = Ed25519PrivateKey.from_private_bytes(ed25519_priv_raw)
    sig = priv.sign(header + bytes.fromhex(merkle_root_hex))
    assert len(sig) == 64

    frame = header + sig
    return base64.b64encode(frame).decode("ascii"), len(frame)


def verify_offline_release_token(
    token_b64: str,
    expected_exam_id: str,
    merkle_root_hex: str,
    ed25519_pub_raw: bytes,
) -> Dict:
    try:
        frame = base64.b64decode(token_b64.strip(), validate=True)
    except Exception:
        return {"ok": False, "reason": "Invalid Base64 token encoding."}

    if len(frame) > 200:
        return {"ok": False, "reason": f"Payload exceeds 200-byte limit ({len(frame)} bytes)."}
    if len(frame) not in (108, 140):
        return {"ok": False, "reason": f"Unexpected frame length ({len(frame)} bytes; expected 108 or 140 bytes)."}

    exam_str = frame[0:4].decode("ascii", errors="replace").strip()
    if exam_str != expected_exam_id:
        return {"ok": False, "reason": f"ExamID mismatch (got '{exam_str}', expected '{expected_exam_id}')."}

    valid_from, valid_until = struct.unpack(">II", frame[4:12])
    now = int(time.time())
    if now < valid_from - 300:
        return {"ok": False, "reason": "Token is not yet valid (premature release rejected)."}
    if now > valid_until + 300:
        return {"ok": False, "reason": "Token has expired."}

    if len(frame) == 140:
        header = frame[0:76]
        master_secret = frame[12:44]
        time_secret = frame[44:76]
        sig = frame[76:140]
    else:
        header = frame[0:44]
        master_secret = frame[12:44]
        time_secret = b""
        sig = frame[44:108]

    pub = Ed25519PublicKey.from_public_bytes(ed25519_pub_raw)
    try:
        pub.verify(sig, header + bytes.fromhex(merkle_root_hex))
    except Exception:
        return {"ok": False, "reason": "Ed25519 signature verification FAILED — token was tampered or forged."}

    return {
        "ok": True,
        "byte_length": len(frame),
        "exam_id": exam_str,
        "valid_from": valid_from,
        "valid_until": valid_until,
        "master_secret": master_secret,
        "time_secret": time_secret,
    }


# =============================================================================
# SHA-256 Merkle Tree (500 Leaves -> Depth 9)
# =============================================================================
def build_merkle_tree(leaf_hashes: List[str]) -> Tuple[str, List[List[str]]]:
    levels: List[List[str]] = [list(leaf_hashes)]
    cur = list(leaf_hashes)
    while len(cur) > 1:
        nxt: List[str] = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(sha256_hex(left + right))
        levels.append(nxt)
        cur = nxt
    return levels[-1][0], levels


def get_merkle_proof(levels: List[List[str]], leaf_index: int) -> List[Dict]:
    proof: List[Dict] = []
    idx = leaf_index
    for lvl in range(len(levels) - 1):
        nodes = levels[lvl]
        is_right = (idx % 2) == 1
        sib_idx = idx - 1 if is_right else min(idx + 1, len(nodes) - 1)
        proof.append({
            "level": lvl,
            "position": "left" if is_right else "right",
            "hash": nodes[sib_idx],
        })
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, proof: List[Dict], expected_root: str) -> Tuple[bool, str]:
    cur = leaf_hash
    for step in proof:
        if step["position"] == "left":
            cur = sha256_hex(step["hash"] + cur)
        else:
            cur = sha256_hex(cur + step["hash"])
    return cur == expected_root, cur


# =============================================================================
# Invisible Zero-Width Unicode Watermarking (Layer 1 Leak Detection)
# Encodes 10-bit center index (0..499) + 2-bit parity using \u200b (0), \u200c (1)
# wrapped in \u200d frame delimiters.
# =============================================================================
_ZW_ZERO = "\u200b"
_ZW_ONE = "\u200c"
_ZW_DELIM = "\u200d"


_DEFAULT_WM_MAC_KEY = b"ghost-paper-vx14-wm-mac"


def _wm_mac8(center_idx: int, mac_key: bytes = _DEFAULT_WM_MAC_KEY) -> int:
    digest = hashlib.sha256(mac_key + center_idx.to_bytes(2, "big")).digest()
    return digest[0]


def encode_zero_width_watermark(center_idx: int, mac_key: bytes = _DEFAULT_WM_MAC_KEY) -> str:
    if not (0 <= center_idx < 1024):
        raise ValueError("center_idx out of 10-bit range")
    mac8 = _wm_mac8(center_idx, mac_key)
    val = (center_idx << 8) | mac8
    bits = "".join(_ZW_ONE if ((val >> b) & 1) else _ZW_ZERO for b in range(17, -1, -1))
    return f"{_ZW_DELIM}{bits}{_ZW_DELIM}"


def decode_zero_width_watermarks(text: str, mac_key: bytes = _DEFAULT_WM_MAC_KEY) -> List[int]:
    found: List[int] = []
    parts = text.split(_ZW_DELIM)
    for seg in parts:
        cleaned = "".join(ch for ch in seg if ch in (_ZW_ZERO, _ZW_ONE))
        if len(cleaned) != 18:
            continue
        val = 0
        for ch in cleaned:
            val = (val << 1) | (1 if ch == _ZW_ONE else 0)
        center_idx = val >> 8
        mac8 = val & 0xFF
        if _wm_mac8(center_idx, mac_key) == mac8 and 0 <= center_idx < 500:
            found.append(center_idx)
    return found


# =============================================================================
# Phase 1 Additive Helpers: Token Replay ID, Custom Window & Signed Merkle Roots
# =============================================================================
def derive_token_id(token_b64: str) -> str:
    """Derive a unique deterministic 24-hex-char Token ID (jti) for replay tracking."""
    return sha256_hex(token_b64.strip())[:24].upper()


def mint_custom_window_token(
    exam_id: str,
    master_secret: bytes,
    merkle_root_hex: str,
    ed25519_priv_raw: bytes,
    valid_from: int,
    valid_until: int,
) -> Tuple[str, int]:
    """Mint a 108-byte Ed25519 token with explicit timestamps (used for time-lock testing)."""
    exam_bytes = exam_id.encode("ascii")[:4].ljust(4, b" ")
    header = exam_bytes + struct.pack(">II", valid_from, valid_until) + master_secret
    priv = Ed25519PrivateKey.from_private_bytes(ed25519_priv_raw)
    sig = priv.sign(header + bytes.fromhex(merkle_root_hex))
    frame = header + sig
    return base64.b64encode(frame).decode("ascii"), len(frame)


def sign_merkle_root(merkle_root_hex: str, exam_id: str, ed25519_priv_raw: bytes) -> str:
    """Digitally sign the global SHA-256 Merkle root with Ed25519."""
    priv = Ed25519PrivateKey.from_private_bytes(ed25519_priv_raw)
    msg = f"MERKLE|{exam_id}|{merkle_root_hex}".encode("utf-8")
    return priv.sign(msg).hex()


def verify_merkle_root_signature(
    merkle_root_hex: str,
    exam_id: str,
    sig_hex: str,
    ed25519_pub_raw: bytes,
) -> bool:
    """Verify an Ed25519-signed Merkle root checkpoint."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(ed25519_pub_raw)
        msg = f"MERKLE|{exam_id}|{merkle_root_hex}".encode("utf-8")
        pub.verify(bytes.fromhex(sig_hex), msg)
        return True
    except Exception:
        return False


# =============================================================================
# Phase 2 Additive Helpers: Hash-Chained & Ed25519-Signed Chain of Custody
# =============================================================================
def sign_custody_entry(
    prev_hash: str,
    stage: str,
    actor: str,
    center_id: str,
    summary: str,
    created_at: str,
    ed25519_priv_raw: bytes,
) -> Tuple[str, str]:
    """Compute SHA-256 hash-chain link and Ed25519 signature for a custody ledger entry."""
    payload = f"{prev_hash}|{created_at}|{stage}|{actor}|{center_id}|{summary}".encode("utf-8")
    entry_hash = hashlib.sha256(payload).hexdigest()
    priv = Ed25519PrivateKey.from_private_bytes(ed25519_priv_raw)
    sig_hex = priv.sign(entry_hash.encode("utf-8")).hex()
    return entry_hash, sig_hex


def verify_custody_entry(
    prev_hash: str,
    stage: str,
    actor: str,
    center_id: str,
    summary: str,
    created_at: str,
    entry_hash: str,
    signature_hex: str,
    ed25519_pub_raw: bytes,
) -> bool:
    """Verify both the SHA-256 hash-chain link and Ed25519 signature."""
    try:
        payload = f"{prev_hash}|{created_at}|{stage}|{actor}|{center_id}|{summary}".encode("utf-8")
        expected_hash = hashlib.sha256(payload).hexdigest()
        if expected_hash != entry_hash:
            return False
        pub = Ed25519PublicKey.from_public_bytes(ed25519_pub_raw)
        pub.verify(bytes.fromhex(signature_hex), entry_hash.encode("utf-8"))
        return True
    except Exception:
        return False

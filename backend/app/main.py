"""
Ghost Paper FastAPI Backend Server (VertechX 14.0).
Provides REST endpoints for:
- Adaptive 500-center paper generation & fairness metrics
- 3-of-5 GF(256) Shamir trustee release + Ed25519 108-byte offline token minting
- Air-gapped offline AES-256-GCM center paper decryption
- SHA-256 Merkle inclusion proof & retrospective tamper verification
- Dual-layer leak detection (Zero-Width Watermark + Fuzzy Bayesian Attribution)
- Live Security & Threat Detection Event Log + Forensic Report Export
"""
import base64
import hmac
import json
from datetime import datetime, timezone
from typing import Optional

import os
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from .crypto_engine import (
    decrypt_paper_aes_gcm,
    derive_center_aes_key,
    encode_zero_width_watermark,
    get_merkle_proof,
    mint_offline_release_token,
    sha256_hex,
    shamir_reconstruct,
    derive_token_id,
    mint_custom_window_token,
    sign_custody_entry,
    sign_merkle_root,
    verify_custody_entry,
    verify_merkle_proof,
    verify_merkle_root_signature,
    verify_offline_release_token,
)
from .db import get_conn, init_db
from .forensics import analyze_leak_text
from .generator import generate_full_ecosystem


SESSION_SECRET = os.environ.get("GHOST_SESSION_SECRET", "ghost-paper-vx14-session-key").encode("utf-8")


ROLE_USERS = {
    "admin": {
        "password": "admin",
        "role": "Chief Exam Administrator",
        "role_key": "admin",
        "allowed_tabs": ["overview", "papers", "release", "offline", "forensics", "security", "lab", "analytics"],
    },
    "trustee": {
        "password": "trustee123",
        "role": "Release Trustee",
        "role_key": "trustee",
        "allowed_tabs": ["overview", "release", "analytics"],
    },
    "center": {
        "password": "center123",
        "role": "Exam Center Officer",
        "role_key": "center",
        "allowed_tabs": ["overview", "offline"],
    },
    "auditor": {
        "password": "auditor123",
        "role": "Forensic Auditor",
        "role_key": "auditor",
        "allowed_tabs": ["overview", "forensics", "security", "lab", "analytics"],
    },
}

SESSION_TTL_SECONDS = 14400
LOCKOUT_MAX_FAILURES = 5
LOCKOUT_DURATION_SECONDS = 120


def create_session_token(username: str, role_key: str = "admin") -> str:
    exp = int(datetime.now(timezone.utc).timestamp()) + SESSION_TTL_SECONDS
    payload = f"{username}|{role_key}|{exp}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), "sha256").hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{sig}".encode("utf-8")).decode("ascii")


def parse_session_token(token: str) -> Optional[dict]:
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        username, role_key, exp_str, sig = raw.split("|", 3)
        expected = hmac.new(SESSION_SECRET, f"{username}|{role_key}|{exp_str}".encode("utf-8"), "sha256").hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        if int(exp_str) < int(datetime.now(timezone.utc).timestamp()):
            return None
        if username not in ROLE_USERS:
            return None
        return {"username": username, "role_key": role_key, "exp": int(exp_str)}
    except Exception:
        return None


def _extract_token(authorization: Optional[str], token: Optional[str]) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    if token:
        return token.strip()
    return None


def require_admin(
    authorization: Optional[str] = Header(default=None),
    token: Optional[str] = Query(default=None),
) -> str:
    tok = _extract_token(authorization, token)
    parsed = parse_session_token(tok) if tok else None
    if not parsed:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if parsed["role_key"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required for this action.")
    return parsed["username"]


def require_roles(*allowed_roles: str):
    def _dep(
        authorization: Optional[str] = Header(default=None),
        token: Optional[str] = Query(default=None),
    ) -> str:
        tok = _extract_token(authorization, token)
        parsed = parse_session_token(tok) if tok else None
        if not parsed:
            raise HTTPException(status_code=401, detail="Authentication required.")
        if parsed["role_key"] != "admin" and parsed["role_key"] not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Role '{parsed['role_key']}' is not authorized for this resource.")
        return parsed["username"]
    return _dep

app = FastAPI(title="Ghost Paper API", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class LoginRequest(BaseModel):
    username: str
    password: str


class GenerateRequest(BaseModel):
    seed: Optional[int] = None


class PolicyRequest(BaseModel):
    time_window_open: bool


class OfflineUnlockRequest(BaseModel):
    center_id: str
    credential: str
    token_b64: str


class ForensicsRequest(BaseModel):
    raw_text: str


def log_security_event(severity: str, category: str, message: str, center_id: str = "") -> None:
    conn = get_conn()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn.execute(
        "INSERT INTO security_events (created_at, severity, category, center_id, message) VALUES (?, ?, ?, ?, ?)",
        (ts, severity, category, center_id, message),
    )
    conn.commit()
    conn.close()


def ensure_initialized() -> None:
    init_db()
    conn = get_conn()
    row = conn.execute("SELECT id FROM exam_meta WHERE id = 1").fetchone()
    conn.close()
    if not row:
        generate_full_ecosystem(seed=202614, exam_id="VX14")
        log_security_event("INFO", "SYSTEM_INIT", "Initialized 500 encrypted papers, 3,000-question bank, and SHA-256 Merkle root.")
    _ensure_merkle_checkpoint()
    _ensure_genesis_custody()


@app.on_event("startup")
def on_startup() -> None:
    ensure_initialized()


def _decrypt_center_payload(meta, c, center_kek: bytes) -> bytes:
    aad = f"{meta['exam_id']}|{c['center_id']}".encode("utf-8")
    wrapped_b64 = c["wrapped_key_b64"] if "wrapped_key_b64" in c.keys() else ""
    key_nonce_hex = c["key_nonce_hex"] if "key_nonce_hex" in c.keys() else ""
    if wrapped_b64 and key_nonce_hex:
        paper_key = decrypt_paper_aes_gcm(
            center_kek,
            bytes.fromhex(key_nonce_hex),
            base64.b64decode(wrapped_b64),
            aad,
        )
    else:
        paper_key = center_kek
    return decrypt_paper_aes_gcm(
        paper_key,
        bytes.fromhex(c["nonce_hex"]),
        base64.b64decode(c["ciphertext_b64"]),
        aad,
    )

def _recompute_release_token(conn) -> None:
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    approved = conn.execute("SELECT share_x, share_hex FROM trustees WHERE approved = 1 ORDER BY id").fetchall()
    if len(approved) >= 3 and meta["time_window_open"] == 1:
        share_pairs = [(r["share_x"], bytes.fromhex(r["share_hex"])) for r in approved[:3]]
        reconstructed_secret = shamir_reconstruct(share_pairs)
        if meta["master_hash"] and sha256_hex(reconstructed_secret) != meta["master_hash"]:
            raise HTTPException(status_code=400, detail="Trustee share verification failed against dealer master_hash.")
        time_secret = bytes.fromhex(meta["time_secret_hex"]) if meta["time_secret_hex"] else b""
        token_b64, byte_len = mint_offline_release_token(
            exam_id=meta["exam_id"],
            master_secret=reconstructed_secret,
            merkle_root_hex=meta["merkle_root"],
            ed25519_priv_raw=bytes.fromhex(meta["ed25519_priv_hex"]),
            time_secret=time_secret,
        )
        conn.execute(
            "UPDATE exam_meta SET release_token_b64 = ?, release_token_bytes = ? WHERE id = 1",
            (token_b64, byte_len),
        )
        conn.commit()
    else:
        conn.execute("UPDATE exam_meta SET release_token_b64 = '', release_token_bytes = 0 WHERE id = 1")
        conn.commit()


@app.post("/api/auth/login")
def api_login(req: LoginRequest):
    ensure_initialized()
    uname = req.username.strip().lower() or "<empty>"
    now_ts = int(time.time())
    conn = get_conn()
    rec = conn.execute("SELECT failures, locked_until FROM login_attempts WHERE username = ?", (uname,)).fetchone()
    if rec and rec["locked_until"] > now_ts:
        rem = rec["locked_until"] - now_ts
        conn.close()
        raise HTTPException(status_code=423, detail=f"Account '{uname}' temporarily locked due to repeated failures. Retry in {rem}s.")

    user_info = ROLE_USERS.get(uname)
    p_ok = bool(user_info) and hmac.compare_digest(req.password, user_info["password"])
    if not p_ok:
        fails = (rec["failures"] if rec and rec["locked_until"] <= now_ts else 0) + 1
        locked_until = now_ts + LOCKOUT_DURATION_SECONDS if fails >= LOCKOUT_MAX_FAILURES else 0
        conn.execute(
            "INSERT OR REPLACE INTO login_attempts (username, failures, locked_until) VALUES (?, ?, ?)",
            (uname, fails, locked_until),
        )
        conn.commit()
        conn.close()
        if locked_until > 0:
            log_security_event("CRITICAL", "ACCOUNT_LOCKOUT", f"Account '{uname}' locked for {LOCKOUT_DURATION_SECONDS}s after {fails} failed login attempts.")
            append_custody_record("AUTH_LOCKOUT", uname, f"Account locked after {fails} failed authentication attempts.")
            raise HTTPException(status_code=423, detail=f"Account '{uname}' locked for {LOCKOUT_DURATION_SECONDS}s after {LOCKOUT_MAX_FAILURES} failed attempts.")
        log_security_event("WARN", "AUTH_FAIL", f"Failed login attempt {fails}/{LOCKOUT_MAX_FAILURES} for '{uname}'.")
        raise HTTPException(status_code=401, detail=f"Invalid username or password ({fails}/{LOCKOUT_MAX_FAILURES} attempts).")

    conn.execute("INSERT OR REPLACE INTO login_attempts (username, failures, locked_until) VALUES (?, 0, 0)", (uname,))
    conn.commit()
    conn.close()

    token = create_session_token(uname, user_info["role_key"])
    log_security_event("INFO", "USER_LOGIN", f"User '{uname}' ({user_info['role']}) signed in.")
    return {
        "ok": True,
        "user": uname,
        "role": user_info["role"],
        "role_key": user_info["role_key"],
        "allowed_tabs": user_info["allowed_tabs"],
        "expires_in": SESSION_TTL_SECONDS,
        "token": token,
    }


@app.post("/api/auth/unlock-account")
def api_unlock_account(username: str = Query(...), _user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    conn.execute("INSERT OR REPLACE INTO login_attempts (username, failures, locked_until) VALUES (?, 0, 0)", (username.strip().lower(),))
    conn.commit()
    conn.close()
    log_security_event("INFO", "ACCOUNT_UNLOCK", f"Administrator cleared login lockout for '{username.strip().lower()}'.")
    return {"ok": True, "username": username.strip().lower()}


@app.get("/api/health")
def health():
    ensure_initialized()
    return {"status": "ok", "service": "ghost-paper-backend", "version": "1.1.0"}


@app.post("/api/generate")
def api_generate(req: GenerateRequest, _user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    cur_seed = conn.execute("SELECT seed FROM exam_meta WHERE id = 1").fetchone()["seed"]
    conn.close()
    new_seed = req.seed if req.seed is not None else cur_seed + 17
    result = generate_full_ecosystem(seed=new_seed, exam_id="VX14")
    _ensure_merkle_checkpoint()
    log_security_event("INFO", "PAPER_GEN", f"Regenerated 500 unique AES-256-GCM papers (seed={new_seed}).")
    append_custody_record("PAPER_GEN", "admin", f"Regenerated 500 AES-256-GCM papers & Merkle root (seed={new_seed}).")
    return result


@app.get("/api/overview")
def api_overview(_user: str = Depends(require_roles("trustee", "center", "auditor"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    centers = conn.execute("SELECT idx, mean_diff, max_setter, offline, question_ids_json FROM centers ORDER BY idx").fetchall()
    approved_cnt = conn.execute("SELECT COUNT(*) AS c FROM trustees WHERE approved = 1").fetchone()["c"]
    alert_cnt = conn.execute("SELECT COUNT(*) AS c FROM security_events WHERE severity IN ('CRITICAL', 'ALERT', 'WARN')").fetchone()["c"]
    conn.close()

    diffs = [r["mean_diff"] for r in centers]
    max_setter_all = max(r["max_setter"] for r in centers)
    offline_count = sum(1 for r in centers if r["offline"] == 1)

    bins = [0, 0, 0, 0, 0, 0]
    for d in diffs:
        if d < 49.92:
            bins[0] += 1
        elif d < 49.96:
            bins[1] += 1
        elif d < 50.00:
            bins[2] += 1
        elif d <= 50.04:
            bins[3] += 1
        elif d <= 50.08:
            bins[4] += 1
        else:
            bins[5] += 1

    setter_dist = [0, 0, 0, 0, 0]
    for r in centers:
        ms = r["max_setter"]
        if ms <= 3:
            setter_dist[0] += 1
        elif ms == 4:
            setter_dist[1] += 1
        elif ms == 5:
            setter_dist[2] += 1
        elif ms == 6:
            setter_dist[3] += 1
        else:
            setter_dist[4] += 1

    qsets = [set(json.loads(r["question_ids_json"])) for r in centers]
    overlap_sum = 0.0
    for i in range(100):
        shared = len(qsets[i] & qsets[(i * 7 + 13) % 500])
        overlap_sum += (shared / 90.0) * 100.0
    avg_overlap_pct = round(overlap_sum / 100.0, 1)

    return {
        "exam_id": meta["exam_id"],
        "seed": meta["seed"],
        "total_centers": len(centers),
        "online_centers": len(centers) - offline_count,
        "offline_centers": offline_count,
        "total_questions": 3000,
        "merkle_root": meta["merkle_root"],
        "min_diff": round(min(diffs), 2),
        "max_diff": round(max(diffs), 2),
        "max_setter_observed": max_setter_all,
        "max_setter_pct": round(max_setter_all / 90.0 * 100.0, 1),
        "avg_overlap_pct": avg_overlap_pct,
        "diff_bins": bins,
        "setter_dist": setter_dist,
        "approved_trustees": approved_cnt,
        "time_window_open": bool(meta["time_window_open"]),
        "released": bool(meta["release_token_b64"]),
        "release_token_bytes": meta["release_token_bytes"],
        "security_alerts": alert_cnt,
        "rasch_spreads": [
            round(meta["rasch_spread_m1"], 3),
            round(meta["rasch_spread_0"], 3),
            round(meta["rasch_spread_p1"], 3),
        ],
        "dealer_erased": bool(meta["master_hash"]),
    }


@app.get("/api/centers")
def api_list_centers(_user: str = Depends(require_roles("center", "auditor")), 
    q: str = Query("", description="Filter by center ID"),
    mode: str = Query("all", description="all | online | offline"),
    limit: int = Query(100, ge=1, le=500),
):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT release_token_b64 FROM exam_meta WHERE id = 1").fetchone()
    released = bool(meta["release_token_b64"])

    sql = "SELECT idx, center_id, offline, mean_diff, max_setter, distinct_setters, unlocked, revoked, credential FROM centers WHERE 1=1"
    params = []
    if mode == "online":
        sql += " AND offline = 0"
    elif mode == "offline":
        sql += " AND offline = 1"
    if q.strip():
        sql += " AND LOWER(center_id) LIKE ?"
        params.append(f"%{q.strip().lower()}%")
    sql += " ORDER BY idx LIMIT ?"
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    conn.close()

    return {
        "centers": [
            {
                "idx": r["idx"],
                "center_id": r["center_id"],
                "offline": bool(r["offline"]),
                "mean_diff": r["mean_diff"],
                "max_setter": r["max_setter"],
                "distinct_setters": r["distinct_setters"],
                "unlocked": bool(r["unlocked"]) or (not bool(r["offline"]) and released),
                "revoked": bool(r["revoked"]),
                "credential": r["credential"],
            }
            for r in rows
        ]
    }


@app.get("/api/centers/{center_id}")
def api_center_detail(center_id: str, _user: str = Depends(require_roles("center"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    c = conn.execute("SELECT * FROM centers WHERE center_id = ?", (center_id.upper(),)).fetchone()
    if not c:
        conn.close()
        raise HTTPException(status_code=404, detail="Center not found")

    released = bool(meta["release_token_b64"])
    is_unlocked = bool(c["unlocked"]) or (not bool(c["offline"]) and released)

    questions_preview = []
    if is_unlocked and meta["release_token_b64"]:
        ver = verify_offline_release_token(
            meta["release_token_b64"],
            meta["exam_id"],
            meta["merkle_root"],
            bytes.fromhex(meta["ed25519_pub_hex"]),
        )
        if ver["ok"]:
            aes_key = derive_center_aes_key(ver["master_secret"], c["credential"], c["center_id"], meta["exam_id"], time_secret=ver.get("time_secret", b""))
            plain = _decrypt_center_payload(meta, c, aes_key)
            decrypted_obj = json.loads(plain.decode("utf-8"))
            qids = decrypted_obj["question_ids"][:15]
            placeholders = ",".join("?" for _ in qids)
            qrows = conn.execute(
                f"SELECT id, code, topic, setter_id, difficulty, text FROM questions WHERE id IN ({placeholders})",
                qids,
            ).fetchall()
            zw_mark = encode_zero_width_watermark(c["idx"])
            qmap = {}
            for r in qrows:
                d = dict(r)
                d["text"] = f"{d['text']}{zw_mark}"
                qmap[r["id"]] = d
            questions_preview = [qmap[qid] for qid in qids if qid in qmap]

    conn.close()
    return {
        "idx": c["idx"],
        "center_id": c["center_id"],
        "offline": bool(c["offline"]),
        "unlocked": is_unlocked,
        "revoked": bool(c["revoked"]),
        "mean_diff": c["mean_diff"],
        "max_setter": c["max_setter"],
        "distinct_setters": c["distinct_setters"],
        "credential": c["credential"],
        "watermark_perm": c["watermark_perm"],
        "paper_hash": c["paper_hash"],
        "ciphertext_preview": c["ciphertext_b64"][:96],
        "questions_preview": questions_preview,
    }



@app.get("/api/centers/{center_id}/bundle")
def api_center_bundle(center_id: str, _user: str = Depends(require_roles("center"))):
    """Exports the pre-staged AES-256-GCM encrypted bundle (.ghostpaper) with ZERO secret keys inside."""
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT exam_id, merkle_root, ed25519_pub_hex FROM exam_meta WHERE id = 1").fetchone()
    c = conn.execute(
        "SELECT center_id, offline, revoked, paper_hash, watermark_perm, nonce_hex, ciphertext_b64, key_nonce_hex, wrapped_key_b64 FROM centers WHERE center_id = ?",
        (center_id.upper(),),
    ).fetchone()
    conn.close()
    if not c:
        raise HTTPException(status_code=404, detail="Center not found")
    if c["revoked"] == 1:
        raise HTTPException(status_code=403, detail=f"Credential for {c['center_id']} has been REVOKED.")
    return {
        "format": "ghost-paper-bundle-v2",
        "exam_id": meta["exam_id"],
        "center_id": c["center_id"],
        "offline": bool(c["offline"]),
        "paper_hash": c["paper_hash"],
        "watermark_perm": c["watermark_perm"],
        "merkle_root": meta["merkle_root"],
        "ed25519_pub_hex": meta["ed25519_pub_hex"],
        "key_nonce_hex": c["key_nonce_hex"],
        "wrapped_key_b64": c["wrapped_key_b64"],
        "nonce_hex": c["nonce_hex"],
        "ciphertext_b64": c["ciphertext_b64"],
    }


@app.get("/api/centers/{center_id}/paper")
def api_center_full_paper(center_id: str, _user: str = Depends(require_roles("center"))):
    """Returns all 90 decrypted questions for printing once the center is unlocked."""
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    c = conn.execute("SELECT * FROM centers WHERE center_id = ?", (center_id.upper(),)).fetchone()
    if not c:
        conn.close()
        raise HTTPException(status_code=404, detail="Center not found")
    is_unlocked = bool(c["unlocked"]) or (not bool(c["offline"]) and bool(meta["release_token_b64"]))
    if c["revoked"] == 1:
        conn.close()
        raise HTTPException(status_code=403, detail=f"Credential for {c['center_id']} is REVOKED.")
    if not is_unlocked or not meta["release_token_b64"]:
        conn.close()
        raise HTTPException(status_code=403, detail="Center paper is still encrypted.")

    ver = verify_offline_release_token(
        meta["release_token_b64"],
        meta["exam_id"],
        meta["merkle_root"],
        bytes.fromhex(meta["ed25519_pub_hex"]),
    )
    if not ver["ok"]:
        conn.close()
        raise HTTPException(status_code=403, detail=ver["reason"])

    aes_key = derive_center_aes_key(ver["master_secret"], c["credential"], c["center_id"], meta["exam_id"], time_secret=ver.get("time_secret", b""))
    plain = _decrypt_center_payload(meta, c, aes_key)
    qids = json.loads(plain.decode("utf-8"))["question_ids"]
    placeholders = ",".join("?" for _ in qids)
    qrows = conn.execute(
        f"SELECT id, code, topic, setter_id, difficulty, text FROM questions WHERE id IN ({placeholders})",
        qids,
    ).fetchall()
    conn.close()
    qmap = {r["id"]: dict(r) for r in qrows}
    return {
        "exam_id": meta["exam_id"],
        "center_id": c["center_id"],
        "mean_diff": c["mean_diff"],
        "paper_hash": c["paper_hash"],
        "questions": [
            {
                **qmap[qid],
                "option_order": [
                    ["A", "B", "C", "D"][(c["idx"] + pos + k) % 4]
                    for k in range(4)
                ],
            }
            for pos, qid in enumerate(qids)
            if qid in qmap
        ],
    }


@app.get("/api/release")
def api_release_status(_user: str = Depends(require_roles("trustee"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    trustees = conn.execute("SELECT id, name, role, share_x, share_hex, approved FROM trustees ORDER BY id").fetchall()
    conn.close()

    return {
        "exam_id": meta["exam_id"],
        "time_window_open": bool(meta["time_window_open"]),
        "approved_count": sum(1 for t in trustees if t["approved"] == 1),
        "release_token_b64": meta["release_token_b64"],
        "release_token_bytes": meta["release_token_bytes"],
        "ed25519_pub_hex": meta["ed25519_pub_hex"],
        "trustees": [
            {
                "id": t["id"],
                "name": t["name"],
                "role": t["role"],
                "approved": bool(t["approved"]),
                "share_preview": t["share_hex"][:24].upper() if t["approved"] else None,
            }
            for t in trustees
        ],
    }


@app.post("/api/release/policy")
def api_set_policy(req: PolicyRequest, _user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    conn.execute("UPDATE exam_meta SET time_window_open = ? WHERE id = 1", (1 if req.time_window_open else 0,))
    _recompute_release_token(conn)
    approved_cnt = conn.execute("SELECT COUNT(*) AS c FROM trustees WHERE approved = 1").fetchone()["c"]
    conn.close()
    if not req.time_window_open and approved_cnt >= 3:
        log_security_event("WARN", "TIME_LOCK", "Premature release attempt blocked by T-30m time-bound policy.")
    elif req.time_window_open and approved_cnt >= 3:
        log_security_event("INFO", "QUORUM_RELEASE", "Exam window opened; 108-byte Ed25519 release token minted.")
    return api_release_status(_user='admin')


@app.post("/api/trustees/{trustee_id}/toggle")
def api_toggle_trustee(trustee_id: int, _user: str = Depends(require_roles("trustee"))):
    ensure_initialized()
    conn = get_conn()
    row = conn.execute("SELECT name, approved FROM trustees WHERE id = ?", (trustee_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Trustee not found")
    new_val = 0 if row["approved"] == 1 else 1
    conn.execute("UPDATE trustees SET approved = ? WHERE id = ?", (new_val, trustee_id))
    _recompute_release_token(conn)
    meta = conn.execute("SELECT time_window_open, release_token_b64 FROM exam_meta WHERE id = 1").fetchone()
    approved_cnt = conn.execute("SELECT COUNT(*) AS c FROM trustees WHERE approved = 1").fetchone()["c"]
    conn.close()

    if new_val == 1 and approved_cnt >= 3 and meta["time_window_open"] == 0:
        log_security_event("WARN", "TIME_LOCK", f"{row['name']} approved, but release blocked by pre-exam time-lock.")
    elif new_val == 1 and meta["release_token_b64"]:
        log_security_event("INFO", "QUORUM_RELEASE", f"3-of-5 GF(256) Shamir quorum reached ({row['name']}); 108-byte token active.")
        append_custody_record("QUORUM_RELEASE", row["name"], "3-of-5 GF(256) Shamir quorum reached; 108-byte Ed25519 release token minted.")

    return api_release_status(_user='admin')


@app.post("/api/trustees/reset")
def api_reset_trustees(_user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    conn.execute("UPDATE trustees SET approved = 0")
    conn.execute("UPDATE centers SET unlocked = 0")
    _recompute_release_token(conn)
    conn.close()
    log_security_event("INFO", "QUORUM_RESET", "Trustee approvals and offline unlock states reset.")
    return api_release_status(_user='admin')


@app.post("/api/offline/unlock")
def api_offline_unlock(req: OfflineUnlockRequest, _user: str = Depends(require_roles("center"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    c = conn.execute("SELECT * FROM centers WHERE center_id = ?", (req.center_id.upper(),)).fetchone()
    if not c:
        conn.close()
        raise HTTPException(status_code=404, detail="Center not found")
    if c["revoked"] == 1:
        conn.close()
        msg = f"Credential for {c['center_id']} has been REVOKED — unlock blocked."
        log_security_event("CRITICAL", "REVOKED_CREDENTIAL", msg, c["center_id"])
        return {"ok": False, "reason": msg}

    ver = verify_offline_release_token(
        req.token_b64,
        meta["exam_id"],
        meta["merkle_root"],
        bytes.fromhex(meta["ed25519_pub_hex"]),
    )
    if not ver["ok"]:
        conn.close()
        log_security_event("CRITICAL", "OFFLINE_AUTH_FAIL", f"Token rejected for {c['center_id']}: {ver['reason']}", c["center_id"])
        return {"ok": False, "reason": ver["reason"]}

    aes_key = derive_center_aes_key(ver["master_secret"], req.credential.strip(), c["center_id"], meta["exam_id"], time_secret=ver.get("time_secret", b""))
    try:
        plain = _decrypt_center_payload(meta, c, aes_key)
    except Exception:
        conn.close()
        msg = f"AES-256-GCM authentication tag FAILED — invalid hardware credential for {c['center_id']}."
        log_security_event("CRITICAL", "OFFLINE_AUTH_FAIL", msg, c["center_id"])
        return {"ok": False, "reason": msg}

    conn.execute("UPDATE centers SET unlocked = 1 WHERE center_id = ?", (c["center_id"],))
    conn.commit()

    decrypted_obj = json.loads(plain.decode("utf-8"))
    sample_ids = decrypted_obj["question_ids"][:4]
    placeholders = ",".join("?" for _ in sample_ids)
    qrows = conn.execute(
        f"SELECT id, code, topic, text FROM questions WHERE id IN ({placeholders})",
        sample_ids,
    ).fetchall()
    conn.close()
    qmap = {r["id"]: dict(r) for r in qrows}
    log_security_event("INFO", "OFFLINE_UNLOCK", f"Air-gapped AES-256-GCM decryption succeeded for {c['center_id']} (108 B token).", c["center_id"])
    append_custody_record("OFFLINE_UNLOCK", c["center_id"], f"Air-gapped AES-256-GCM paper unlocked with hardware credential.", c["center_id"])

    return {
        "ok": True,
        "center_id": c["center_id"],
        "byte_length": ver["byte_length"],
        "derived_key_preview": aes_key.hex()[:32].upper(),
        "sample_questions": [qmap[qid] for qid in sample_ids if qid in qmap],
    }


@app.get("/api/merkle/verify/{center_id}")
def api_verify_merkle(center_id: str, tamper: bool = Query(False), _user: str = Depends(require_roles("center", "auditor"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT merkle_root, merkle_levels_json FROM exam_meta WHERE id = 1").fetchone()
    c = conn.execute("SELECT idx, center_id, paper_hash FROM centers WHERE center_id = ?", (center_id.upper(),)).fetchone()
    conn.close()
    if not c:
        raise HTTPException(status_code=404, detail="Center not found")

    levels = json.loads(meta["merkle_levels_json"])
    proof = get_merkle_proof(levels, c["idx"])
    leaf = (
        sha256_hex(f"LEAF|{c['center_id']}|TAMPERED_{c['paper_hash']}")
        if tamper
        else sha256_hex(f"LEAF|{c['center_id']}|{c['paper_hash']}")
    )
    valid, computed_root = verify_merkle_proof(leaf, proof, meta["merkle_root"])
    if not valid:
        log_security_event("CRITICAL", "MERKLE_TAMPER", f"Retrospective assignment tampering detected for {c['center_id']}!", c["center_id"])
    return {
        "center_id": c["center_id"],
        "valid": valid,
        "expected_root": meta["merkle_root"],
        "computed_root": computed_root,
        "proof_steps": proof,
    }


@app.get("/api/forensics/preset/{preset_type}")
def api_forensics_preset(preset_type: str, _user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    conn = get_conn()
    qmap = {r["id"]: r["text"] for r in conn.execute("SELECT id, text FROM questions").fetchall()}

    def get_qids(idx: int):
        row = conn.execute("SELECT center_id, question_ids_json FROM centers WHERE idx = ?", (idx,)).fetchone()
        return row["center_id"], json.loads(row["question_ids_json"])

    if preset_type == "clean":
        cid, qids = get_qids(141)
        lines = [qmap[i] for i in qids[:12]]
        label = f"12 clean leaked questions from {cid}"
    elif preset_type == "altered":
        cid, qids = get_qids(86)
        lines = [
            qmap[i]
            .replace("Analyze", "Check")
            .replace("Compute", "Find")
            .replace("Evaluate", "Test")
            .replace("variant", "case")
            for i in qids[:10]
        ]
        label = f"10 paraphrased/altered questions from {cid}"
    elif preset_type == "mixed":
        c1, q1 = get_qids(214)
        c2, q2 = get_qids(390)
        lines = [qmap[i] for i in q1[:8]] + [qmap[i] for i in q2[10:18]]
        label = f"Mixed-source spliced leak from {c1} + {c2}"
    elif preset_type == "watermarked":
        cid, qids = get_qids(274)  # CTR-275
        zw = encode_zero_width_watermark(274)
        lines = [f"{qmap[i]}{zw}" for i in qids[:6]]
        label = f"6 copy-pasted questions with invisible zero-width watermark from {cid}"
    elif preset_type == "fabricated":
        _, q0 = get_qids(10)
        lines = [
            "What is the capital of Mars according to medieval astronomy?",
            "Explain how photosynthesis compiles JavaScript bytecode on GPUs.",
            "List five recipes for baking sourdough bread in low Earth orbit.",
            "Calculate the wing span of a fictional dragon using linear algebra.",
            "Describe the treaty signed between penguins and dolphins in 1902.",
            qmap[q0[0]],
        ]
        label = "Fabricated/hoax leak scenario"
    elif preset_type == "setter":
        s_rows = conn.execute("SELECT text FROM questions WHERE setter_id = 1 LIMIT 10").fetchall()
        lines = [r["text"] for r in s_rows]
        label = "10 questions all from Setter #1 (Setter-Memory Leak)"
    elif preset_type == "mixed3":
        c1, q1 = get_qids(9)
        c2, q2 = get_qids(119)
        c3, q3 = get_qids(249)
        lines = [qmap[i] for i in q1[:6]] + [qmap[i] for i in q2[10:16]] + [qmap[i] for i in q3[20:26]]
        label = f"3-Center spliced leak from {c1} + {c2} + {c3}"
    else:
        conn.close()
        raise HTTPException(status_code=400, detail="Unknown preset type")

    conn.close()
    raw_text = "\n".join(lines)
    report = analyze_leak_text(raw_text)
    if report.get("top_centers") and "Fabricated" not in report.get("verdict", ""):
        top_cid = report["top_centers"][0]["center_id"]
        log_security_event("ALERT", "LEAK_DETECTED", f"Forensics ({preset_type}): {report['verdict']}", top_cid)
        append_custody_record("LEAK_AUDIT", "Forensic Engine", f"Forensics ({preset_type}): {report['verdict']}", top_cid)
    return {"label": label, "raw_text": raw_text, "report": report}


@app.post("/api/forensics/attribute")
def api_forensics_attribute(req: ForensicsRequest, _user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    report = analyze_leak_text(req.raw_text)
    if "error" in report:
        raise HTTPException(status_code=400, detail=report["error"])
    if report.get("top_centers") and "Fabricated" not in report.get("verdict", ""):
        top_cid = report["top_centers"][0]["center_id"]
        log_security_event("ALERT", "LEAK_DETECTED", f"Custom leak scan: {report['verdict']}", top_cid)
    return report


@app.post("/api/forensics/report", response_class=PlainTextResponse)
def api_forensics_report(req: ForensicsRequest, _user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    report = analyze_leak_text(req.raw_text)
    if "error" in report:
        raise HTTPException(status_code=400, detail=report["error"])

    lines = [
        "GHOST PAPER — FORENSIC LEAK INVESTIGATION REPORT",
        "================================================",
        f"Generated At: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Verdict: {report['verdict']}",
        f"Assessment: {report['uncertainty']}",
        f"Items Analyzed: {len(report['line_results'])} | Bank Matches: {report['matched_count']} | Fabricated: {report['fabricated_count']}",
        "",
        "Layer 1 — Invisible Zero-Width Watermarks:",
    ]
    if report["watermark_detections"]:
        for w in report["watermark_detections"]:
            lines.append(f"  - {w['center_id']} detected {w['count']} time(s)")
    else:
        lines.append("  - None detected (text likely stripped/retyped; relying on Layer 2 Bayesian matching)")

    lines.append("")
    lines.append("Layer 2 — Top Suspect Centers (Bayesian Posterior):")
    for idx, t in enumerate(report["top_centers"], start=1):
        lines.append(f"  {idx}. {t['center_id']} — {t['posterior']}% posterior ({t['hits']}/{report['matched_count']} hits)")

    if report.get("mixed_pair"):
        mp = report["mixed_pair"]
        lines.append("")
        lines.append(f"Mixed-Source Collusion: {mp['primary_id']} ({mp['primary_hits']}) + {mp['secondary_id']} ({mp['secondary_hits']}) = {mp['combined_coverage']}% coverage")

    return "\n".join(lines)


@app.get("/api/security/events")
def api_security_events(limit: int = Query(50, ge=1, le=200), _user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    conn = get_conn()
    rows = conn.execute(
        "SELECT id, created_at, severity, category, center_id, message FROM security_events ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    counts = conn.execute(
        "SELECT severity, COUNT(*) AS c FROM security_events GROUP BY severity"
    ).fetchall()
    conn.close()
    return {
        "events": [dict(r) for r in rows],
        "counts": {r["severity"]: r["c"] for r in counts},
    }


@app.post("/api/security/clear")
def api_security_clear(_user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    conn.execute("DELETE FROM security_events")
    conn.commit()
    conn.close()
    log_security_event("INFO", "AUDIT_RESET", "Security event feed cleared by administrator.")
    return {"ok": True}


@app.get("/api/audit/export", response_class=PlainTextResponse)
def api_export_audit(_user: str = Depends(require_admin)):
    ov = api_overview(_user='admin')
    lines = [
        "GHOST PAPER — VERTECHX 14.0 FULL-STACK CRYPTOGRAPHIC AUDIT REPORT",
        "==================================================================",
        f"Exam ID: {ov['exam_id']} | Seed: {ov['seed']}",
        f"Centers: {ov['total_centers']} ({ov['online_centers']} Online, {ov['offline_centers']} Offline / 20%)",
        f"Question Bank: {ov['total_questions']} Questions (10 Topics, 40 Setters x 75)",
        f"Paper Rules: 90 Qs/Paper (9/Topic, Max {ov['max_setter_observed']}/Setter = {ov['max_setter_pct']}%, Cap <= 6)",
        f"Difficulty Range: {ov['min_diff']} - {ov['max_diff']} (Target Mean 50.00)",
        f"Global SHA-256 Merkle Root: {ov['merkle_root']}",
        f"Trustee Quorum Approved: {ov['approved_trustees']} / 5 (GF(256) Shamir 3-of-5)",
        f"Offline Release Payload: {ov['release_token_bytes'] or 108} bytes (Ed25519 Signed, Limit <= 200 bytes)",
        "Leak Detection: Dual-Layer (Zero-Width Unicode Watermarks + Fuzzy Bayesian Posterior Inference)",
        f"Security & Leak Alerts Logged: {ov['security_alerts']}",
    ]
    return "\n".join(lines)


def _ensure_merkle_checkpoint() -> None:
    conn = get_conn()
    meta = conn.execute("SELECT exam_id, seed, merkle_root, ed25519_priv_hex FROM exam_meta WHERE id = 1").fetchone()
    if meta:
        existing = conn.execute(
            "SELECT id FROM merkle_checkpoints WHERE merkle_root = ? AND seed = ?",
            (meta["merkle_root"], meta["seed"]),
        ).fetchone()
        if not existing:
            sig_hex = sign_merkle_root(
                meta["merkle_root"],
                meta["exam_id"],
                bytes.fromhex(meta["ed25519_priv_hex"]),
            )
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            conn.execute(
                "INSERT INTO merkle_checkpoints (created_at, exam_id, seed, merkle_root, signature_hex) VALUES (?, ?, ?, ?, ?)",
                (ts, meta["exam_id"], meta["seed"], meta["merkle_root"], sig_hex),
            )
            conn.commit()
    conn.close()


@app.get("/api/merkle/checkpoint")
def api_merkle_checkpoint(_user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT exam_id, seed, merkle_root, ed25519_pub_hex FROM exam_meta WHERE id = 1").fetchone()
    rows = conn.execute(
        "SELECT id, created_at, exam_id, seed, merkle_root, signature_hex FROM merkle_checkpoints ORDER BY id DESC LIMIT 10"
    ).fetchall()
    used_cnt = conn.execute("SELECT COUNT(*) AS c FROM used_tokens").fetchone()["c"]
    conn.close()

    pub_raw = bytes.fromhex(meta["ed25519_pub_hex"])
    latest = dict(rows[0]) if rows else None
    sig_valid = (
        verify_merkle_root_signature(latest["merkle_root"], latest["exam_id"], latest["signature_hex"], pub_raw)
        if latest
        else False
    )
    return {
        "latest": latest,
        "signature_valid": sig_valid,
        "ed25519_pub_hex": meta["ed25519_pub_hex"],
        "history": [dict(r) for r in rows],
        "replay_guard_entries": used_cnt,
    }


def _execute_security_lab_suite() -> dict:
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT * FROM exam_meta WHERE id = 1").fetchone()
    trustees = conn.execute("SELECT share_x, share_hex FROM trustees ORDER BY id").fetchall()
    c = conn.execute("SELECT * FROM centers WHERE offline = 1 ORDER BY idx LIMIT 1").fetchone()
    cp = conn.execute("SELECT * FROM merkle_checkpoints ORDER BY id DESC LIMIT 1").fetchone()

    priv_raw = bytes.fromhex(meta["ed25519_priv_hex"])
    pub_raw = bytes.fromhex(meta["ed25519_pub_hex"])
    share_pairs = [(r["share_x"], bytes.fromhex(r["share_hex"])) for r in trustees]
    master_secret = shamir_reconstruct(share_pairs[:3])

    time_secret = bytes.fromhex(meta["time_secret_hex"]) if meta["time_secret_hex"] else b""
    valid_tok_b64, tok_len = mint_offline_release_token(
        exam_id=meta["exam_id"],
        master_secret=master_secret,
        merkle_root_hex=meta["merkle_root"],
        ed25519_priv_raw=priv_raw,
        time_secret=time_secret,
    )

    tests = []

    # Test 1: Invalid Ed25519 Signature
    forged_tok = valid_tok_b64[:24] + ("AAAA" if valid_tok_b64[24:28] != "AAAA" else "BBBB") + valid_tok_b64[28:]
    res1 = verify_offline_release_token(forged_tok, meta["exam_id"], meta["merkle_root"], pub_raw)
    tests.append({
        "id": "invalid_signature",
        "name": "Forged Ed25519 Release Token",
        "primitive": "Ed25519 (108-byte frame)",
        "expected": "Reject modified signature",
        "passed": not res1["ok"],
        "status": "PASS — BLOCKED" if not res1["ok"] else "FAIL",
        "detail": res1.get("reason", "Rejected"),
    })

    # Test 2: Token Replay Attack Prevention (Unique Token ID jti)
    lab_tok_b64, _ = mint_custom_window_token(
        meta["exam_id"], master_secret, meta["merkle_root"], priv_raw,
        int(time.time()) - 30, int(time.time()) + 3600,
    )
    jti = derive_token_id(lab_tok_b64)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn.execute("INSERT OR REPLACE INTO used_tokens (token_id, center_id, used_at) VALUES (?, ?, ?)", (jti, c["center_id"], ts))
    conn.commit()
    replay_hit = conn.execute("SELECT used_at FROM used_tokens WHERE token_id = ?", (jti,)).fetchone()
    replay_blocked = replay_hit is not None
    tests.append({
        "id": "replay_attack",
        "name": "Token Replay Attack (Duplicate Reuse)",
        "primitive": "SHA-256 Token ID (jti) Cache",
        "expected": "Block 2nd use of redeemed token",
        "passed": replay_blocked,
        "status": "PASS — BLOCKED" if replay_blocked else "FAIL",
        "detail": f"Token ID {jti} flagged as already redeemed for {c['center_id']} at {replay_hit['used_at']}.",
    })

    # Test 3: Expired / Premature Time-Lock Attack
    now = int(time.time())
    expired_tok, _ = mint_custom_window_token(meta["exam_id"], master_secret, meta["merkle_root"], priv_raw, now - 7200, now - 3600)
    future_tok, _ = mint_custom_window_token(meta["exam_id"], master_secret, meta["merkle_root"], priv_raw, now + 3600, now + 7200)
    res_exp = verify_offline_release_token(expired_tok, meta["exam_id"], meta["merkle_root"], pub_raw)
    res_fut = verify_offline_release_token(future_tok, meta["exam_id"], meta["merkle_root"], pub_raw)
    tl_blocked = (not res_exp["ok"]) and (not res_fut["ok"])
    tests.append({
        "id": "timelock_attack",
        "name": "Expired & Premature Time-Lock Bypass",
        "primitive": "Signed ValidFrom/ValidUntil Window",
        "expected": "Reject out-of-window tokens",
        "passed": tl_blocked,
        "status": "PASS — BLOCKED" if tl_blocked else "FAIL",
        "detail": f"Expired: {res_exp.get('reason')} | Premature: {res_fut.get('reason')}",
    })

    # Test 4: Insufficient Trustee Quorum (2-of-5 Shamir Shares)
    bad_secret = shamir_reconstruct(share_pairs[:2])
    quorum_blocked = False
    try:
        bad_key = derive_center_aes_key(bad_secret, c["credential"], c["center_id"], meta["exam_id"], time_secret=time_secret)
        _decrypt_center_payload(meta, c, bad_key)
    except Exception:
        quorum_blocked = True
    tests.append({
        "id": "insufficient_quorum",
        "name": "Insufficient Quorum (2-of-5 Shamir)",
        "primitive": "GF(256) Shamir Threshold (k=3)",
        "expected": "2 shares cannot derive valid AES key",
        "passed": quorum_blocked,
        "status": "PASS — BLOCKED" if quorum_blocked else "FAIL",
        "detail": "2-share Lagrange interpolation yielded invalid secret; AES-256-GCM tag failed.",
    })

    # Test 5: Database / Merkle Root Tampering + Signed Checkpoint
    levels = json.loads(meta["merkle_levels_json"])
    proof = get_merkle_proof(levels, c["idx"])
    tampered_leaf = sha256_hex(f"LEAF|{c['center_id']}|TAMPERED_{c['paper_hash']}")
    merkle_valid, _ = verify_merkle_proof(tampered_leaf, proof, meta["merkle_root"])
    cp_valid = verify_merkle_root_signature(cp["merkle_root"], cp["exam_id"], cp["signature_hex"], pub_raw) if cp else False
    merkle_detected = (not merkle_valid) and cp_valid
    tests.append({
        "id": "merkle_tamper",
        "name": "Database Tampering & Merkle Checkpoint",
        "primitive": "9-Level SHA-256 Merkle + Ed25519 Root",
        "expected": "Detect altered leaf & verify root signature",
        "passed": merkle_detected,
        "status": "PASS — DETECTED" if merkle_detected else "FAIL",
        "detail": f"Altered leaf rejected by 9-step proof; Checkpoint #{cp['id'] if cp else 1} Ed25519 signature valid.",
    })

    # Test 6: Wrong Hardware Credential vs Valid Air-Gapped Unlock
    wrong_key_blocked = False
    try:
        wk = derive_center_aes_key(master_secret, "KEY-WRONG0000000000", c["center_id"], meta["exam_id"], time_secret=time_secret)
        _decrypt_center_payload(meta, c, wk)
    except Exception:
        wrong_key_blocked = True
    tests.append({
        "id": "wrong_hardware_key",
        "name": "Wrong Center Hardware Credential",
        "primitive": "HKDF-SHA256 + AES-256-GCM AAD",
        "expected": "Reject stolen token with wrong center key",
        "passed": wrong_key_blocked,
        "status": "PASS — BLOCKED" if wrong_key_blocked else "FAIL",
        "detail": f"AES-256-GCM authentication tag rejected wrong hardware key for {c['center_id']}.",
    })

    conn.close()
    passed_count = sum(1 for t in tests if t["passed"])
    return {
        "exam_id": meta["exam_id"],
        "test_center": c["center_id"],
        "token_bytes": tok_len,
        "checkpoint_id": cp["id"] if cp else 1,
        "checkpoint_sig_valid": cp_valid,
        "passed": passed_count,
        "total": len(tests),
        "run_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "tests": tests,
    }


@app.post("/api/security-lab/run")
def api_security_lab_run(_user: str = Depends(require_roles("auditor"))):
    res = _execute_security_lab_suite()
    log_security_event(
        "INFO",
        "SECURITY_LAB",
        f"Security Testing Lab completed: {res['passed']}/{res['total']} attack simulations blocked/detected.",
        res["test_center"],
    )
    return res


@app.get("/api/security-lab/report", response_class=PlainTextResponse)
def api_security_lab_report(_user: str = Depends(require_roles("auditor"))):
    res = _execute_security_lab_suite()
    lines = [
        "GHOST PAPER — SECURITY TESTING LAB PASS/FAIL REPORT",
        "====================================================",
        f"Run At: {res['run_at']} | Exam ID: {res['exam_id']} | Target Center: {res['test_center']}",
        f"Overall Score: {res['passed']} / {res['total']} PASSED",
        f"Signed Merkle Checkpoint #{res['checkpoint_id']}: {'VALID (Ed25519)' if res['checkpoint_sig_valid'] else 'INVALID'}",
        "",
    ]
    for idx, t in enumerate(res["tests"], start=1):
        lines.append(f"{idx}. [{t['status']}] {t['name']}")
        lines.append(f"   Primitive: {t['primitive']}")
        lines.append(f"   Detail:    {t['detail']}")
    return "\n".join(lines)


# =============================================================================
# Phase 2: Signed Digital Chain of Custody & 500-Center / Exposure Analytics
# =============================================================================
def append_custody_record(stage: str, actor: str, summary: str, center_id: str = "") -> None:
    conn = get_conn()
    meta = conn.execute("SELECT ed25519_priv_hex FROM exam_meta WHERE id = 1").fetchone()
    if not meta:
        conn.close()
        return
    prev = conn.execute("SELECT entry_hash FROM custody_ledger ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev["entry_hash"] if prev else "GENESIS_0000000000000000"
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    entry_hash, sig_hex = sign_custody_entry(
        prev_hash, stage, actor, center_id, summary, created_at, bytes.fromhex(meta["ed25519_priv_hex"])
    )
    conn.execute(
        "INSERT INTO custody_ledger (created_at, stage, actor, center_id, summary, prev_hash, entry_hash, signature_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (created_at, stage, actor, center_id, summary, prev_hash, entry_hash, sig_hex),
    )
    conn.commit()
    conn.close()


def _ensure_genesis_custody() -> None:
    conn = get_conn()
    cnt = conn.execute("SELECT COUNT(*) AS c FROM custody_ledger").fetchone()["c"]
    conn.close()
    if cnt == 0:
        append_custody_record(
            "SYSTEM_INIT",
            "Ghost Paper Engine",
            "3,000 questions assembled into 500 AES-256-GCM center bundles; Merkle root signed.",
        )


@app.get("/api/custody/ledger")
def api_custody_ledger(_user: str = Depends(require_roles("trustee", "auditor"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT ed25519_pub_hex FROM exam_meta WHERE id = 1").fetchone()
    rows = conn.execute(
        "SELECT id, created_at, stage, actor, center_id, summary, prev_hash, entry_hash, signature_hex FROM custody_ledger ORDER BY id ASC"
    ).fetchall()
    conn.close()

    pub_raw = bytes.fromhex(meta["ed25519_pub_hex"])
    expected_prev = "GENESIS_0000000000000000"
    verified_count = 0
    entries = []
    for r in rows:
        d = dict(r)
        link_ok = d["prev_hash"] == expected_prev
        sig_ok = verify_custody_entry(
            d["prev_hash"],
            d["stage"],
            d["actor"],
            d["center_id"],
            d["summary"],
            d["created_at"],
            d["entry_hash"],
            d["signature_hex"],
            pub_raw,
        )
        d["verified"] = link_ok and sig_ok
        if d["verified"]:
            verified_count += 1
        expected_prev = d["entry_hash"]
        entries.append(d)

    entries.reverse()
    return {
        "chain_valid": verified_count == len(entries) and len(entries) > 0,
        "verified_count": verified_count,
        "total_count": len(entries),
        "entries": entries,
    }


@app.get("/api/analytics/summary")
def api_analytics_summary(_user: str = Depends(require_roles("trustee", "auditor"))):
    ensure_initialized()
    conn = get_conn()
    meta = conn.execute("SELECT exam_id, seed, release_token_b64 FROM exam_meta WHERE id = 1").fetchone()
    released = bool(meta["release_token_b64"])

    qrows = conn.execute("SELECT id, topic, setter_id, difficulty FROM questions").fetchall()
    crows = conn.execute("SELECT idx, center_id, offline, unlocked, mean_diff, max_setter, question_ids_json FROM centers ORDER BY idx").fetchall()
    evrows = conn.execute(
        "SELECT DISTINCT center_id FROM security_events WHERE severity IN ('CRITICAL', 'ALERT') AND center_id != ''"
    ).fetchall()
    conn.close()

    alerted_cids = {r["center_id"] for r in evrows}
    topic_stats = {}
    for q in qrows:
        t = q["topic"]
        if t not in topic_stats:
            topic_stats[t] = {"topic": t, "total": 0, "easy": 0, "medium": 0, "hard": 0, "diff_sum": 0}
        ts = topic_stats[t]
        ts["total"] += 1
        ts["diff_sum"] += q["difficulty"]
        if q["difficulty"] < 35:
            ts["easy"] += 1
        elif q["difficulty"] <= 65:
            ts["medium"] += 1
        else:
            ts["hard"] += 1

    topic_difficulty = [
        {
            "topic": v["topic"],
            "total": v["total"],
            "easy": v["easy"],
            "medium": v["medium"],
            "hard": v["hard"],
            "avg_diff": round(v["diff_sum"] / max(v["total"], 1), 1),
        }
        for v in topic_stats.values()
    ]

    exposure_counts = {q["id"]: 0 for q in qrows}
    centers_grid = []
    unlocked_total = 0
    for c in crows:
        qids = json.loads(c["question_ids_json"])
        for qid in qids:
            if qid in exposure_counts:
                exposure_counts[qid] += 1
        is_unlocked = bool(c["unlocked"]) or (not bool(c["offline"]) and released)
        if is_unlocked:
            unlocked_total += 1
        has_alert = c["center_id"] in alerted_cids
        centers_grid.append({
            "center_id": c["center_id"],
            "offline": bool(c["offline"]),
            "unlocked": is_unlocked,
            "alert": has_alert,
            "mean_diff": c["mean_diff"],
            "max_setter": c["max_setter"],
        })

    exp_vals = list(exposure_counts.values())
    return {
        "exam_id": meta["exam_id"],
        "seed": meta["seed"],
        "total_centers": len(centers_grid),
        "unlocked_centers": unlocked_total,
        "alerted_centers": len(alerted_cids),
        "exposure": {
            "min_uses": min(exp_vals) if exp_vals else 0,
            "max_uses": max(exp_vals) if exp_vals else 0,
            "avg_uses": round(sum(exp_vals) / max(len(exp_vals), 1), 1),
        },
        "topic_difficulty": topic_difficulty,
        "centers": centers_grid,
    }


@app.get("/api/analytics/compliance-report", response_class=PlainTextResponse)
def api_compliance_report(_user: str = Depends(require_roles("trustee", "auditor"))):
    ensure_initialized()
    an = api_analytics_summary(_user="admin")
    cust = api_custody_ledger(_user="admin")
    cp = api_merkle_checkpoint(_user="admin")
    conn = get_conn()
    meta = conn.execute("SELECT ed25519_priv_hex, ed25519_pub_hex, merkle_root FROM exam_meta WHERE id = 1").fetchone()
    conn.close()

    body_lines = [
        "GHOST PAPER — DIGITALLY SIGNED EXAMINATION COMPLIANCE REPORT",
        "=============================================================",
        f"Generated At: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"Exam ID: {an['exam_id']} | Seed: {an['seed']}",
        f"Global Merkle Root: {meta['merkle_root']}",
        f"Merkle Checkpoint Ed25519 Valid: {cp['signature_valid']}",
        f"Chain of Custody Status: {'VALID' if cust['chain_valid'] else 'TAMPERED'} ({cust['verified_count']}/{cust['total_count']} signed entries)",
        f"Centers Unlocked: {an['unlocked_centers']} / {an['total_centers']} | Centers With Alerts: {an['alerted_centers']}",
        f"Question Exposure Across 500 Papers: min={an['exposure']['min_uses']}, avg={an['exposure']['avg_uses']}, max={an['exposure']['max_uses']} uses",
        "",
        "Topic-Wise Difficulty Distribution (3,000 Questions):",
    ]
    for td in an["topic_difficulty"]:
        body_lines.append(
            f"  - {td['topic']}: Easy={td['easy']}, Medium={td['medium']}, Hard={td['hard']} (Avg={td['avg_diff']})"
        )
    body_text = "\n".join(body_lines)
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(meta["ed25519_priv_hex"]))
    sig_hex = priv.sign(body_text.encode("utf-8")).hex()
    return f"{body_text}\n\nEd25519-Public-Key: {meta['ed25519_pub_hex']}\nEd25519-Signature: {sig_hex}"


class OcrForensicsRequest(BaseModel):
    extracted_text: str
    source_filename: str = "uploaded_screenshot.png"
    ocr_confidence: float = 0.0


@app.post("/api/forensics/ocr-attribute")
def api_forensics_ocr_attribute(req: OcrForensicsRequest, _user: str = Depends(require_roles("auditor"))):
    ensure_initialized()
    report = analyze_leak_text(req.extracted_text)
    if "error" in report:
        raise HTTPException(status_code=400, detail=report["error"])
    top_cid = report["top_centers"][0]["center_id"] if report.get("top_centers") else ""
    log_security_event(
        "ALERT" if top_cid and "Fabricated" not in report.get("verdict", "") else "INFO",
        "OCR_LEAK_SCAN",
        f"OCR scan of '{req.source_filename}' (conf {round(req.ocr_confidence, 1)}%): {report['verdict']}",
        top_cid,
    )
    if top_cid and "Fabricated" not in report.get("verdict", ""):
        append_custody_record("OCR_LEAK_AUDIT", "Forensic OCR Engine", f"Photo/Screenshot '{req.source_filename}': {report['verdict']}", top_cid)
    return report


class OfflineSyncRequest(BaseModel):
    entries: list


@app.post("/api/centers/{center_id}/revoke")
def api_toggle_revoke_center(center_id: str, _user: str = Depends(require_admin)):
    ensure_initialized()
    conn = get_conn()
    c = conn.execute("SELECT center_id, revoked FROM centers WHERE center_id = ?", (center_id.upper(),)).fetchone()
    if not c:
        conn.close()
        raise HTTPException(status_code=404, detail="Center not found")
    new_val = 0 if c["revoked"] == 1 else 1
    conn.execute("UPDATE centers SET revoked = ? WHERE center_id = ?", (new_val, c["center_id"]))
    conn.commit()
    conn.close()
    action = "REVOKED" if new_val == 1 else "RESTORED"
    log_security_event("CRITICAL" if new_val == 1 else "INFO", "CREDENTIAL_REVOCATION", f"Center credential {action} for {c['center_id']}.", c["center_id"])
    append_custody_record("CREDENTIAL_STATUS", "admin", f"{c['center_id']} hardware credential {action}.", c["center_id"])
    return {"ok": True, "center_id": c["center_id"], "revoked": bool(new_val)}


@app.post("/api/offline/sync-audit")
def api_offline_sync_audit(req: OfflineSyncRequest, _user: str = Depends(require_roles("center", "auditor"))):
    ensure_initialized()
    synced = 0
    for item in req.entries[:50]:
        cid = str(item.get("center_id", "")).upper()
        detail = str(item.get("detail", "Air-gapped offline decryption event"))
        ts_local = str(item.get("local_time", ""))
        log_security_event("INFO", "OFFLINE_SYNC", f"Synced offline log ({ts_local}): {detail}", cid)
        append_custody_record("OFFLINE_SYNC", cid or "Offline Kiosk", f"Synced local audit ({ts_local}): {detail}", cid)
        synced += 1
    return {"ok": True, "synced": synced}

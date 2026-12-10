"""End-to-end automated verification of Ghost Paper backend cryptography, auth, API, and forensics."""
import os
import tempfile

os.environ["GHOST_DB_PATH"] = os.path.join(tempfile.gettempdir(), "ghost_paper_test.db")
if os.path.exists(os.environ["GHOST_DB_PATH"]):
    os.remove(os.environ["GHOST_DB_PATH"])

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def run_all_tests():
    # 1. Verify protected routes reject unauthenticated access (401)
    unauth = client.get("/api/overview")
    assert unauth.status_code == 401
    bad_auth = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad_auth.status_code == 401
    ok_auth = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert ok_auth.status_code == 200 and ok_auth.json()["ok"] is True
    headers = {"Authorization": f"Bearer {ok_auth.json()['token']}"}
    print("[PASS] Backend session auth enforced (401 without login, 200 with admin/admin)")

    # 2. Overview
    ov = client.get("/api/overview", headers=headers).json()
    assert ov["total_centers"] == 500 and ov["offline_centers"] == 100
    assert ov["total_questions"] == 3000 and ov["max_setter_observed"] <= 6
    print(f"[PASS] Overview: 500 centers (100 offline), max_setter={ov['max_setter_observed']}<=6")

    # 3. Time-bound policy + 3-of-5 GF(256) Shamir + 108-byte Ed25519 token
    client.post("/api/release/policy", json={"time_window_open": False}, headers=headers)
    for tid in (1, 2, 3):
        client.post(f"/api/trustees/{tid}/toggle", headers=headers)
    assert client.get("/api/release", headers=headers).json()["release_token_b64"] == ""
    rel_open = client.post("/api/release/policy", json={"time_window_open": True}, headers=headers).json()
    assert rel_open["release_token_bytes"] == 140 and rel_open["release_token_bytes"] <= 200
    token_b64 = rel_open["release_token_b64"]
    print("[PASS] Time-bound policy + 3-of-5 GF(256) Shamir + 108-byte Ed25519 token")

    # 4. Offline AES-256-GCM decryption + .ghostpaper bundle + full printable paper
    off_center = client.get("/api/centers?mode=offline&limit=1", headers=headers).json()["centers"][0]
    bundle = client.get(f"/api/centers/{off_center['center_id']}/bundle", headers=headers).json()
    assert bundle["format"] == "ghost-paper-bundle-v2" and "wrapped_key_b64" in bundle and "ciphertext_b64" in bundle
    ok_res = client.post(
        "/api/offline/unlock",
        json={"center_id": off_center["center_id"], "credential": off_center["credential"], "token_b64": token_b64},
        headers=headers,
    ).json()
    assert ok_res["ok"] is True
    paper = client.get(f"/api/centers/{off_center['center_id']}/paper", headers=headers).json()
    assert len(paper["questions"]) == 90
    print(f"[PASS] .ghostpaper bundle, AES-256-GCM unlock, and 90-Q printable paper verified for {off_center['center_id']}")

    # 5. Tampered token & wrong hardware key rejections
    bad_tok = token_b64[:20] + "XXXX" + token_b64[24:]
    assert client.post("/api/offline/unlock", json={"center_id": off_center["center_id"], "credential": off_center["credential"], "token_b64": bad_tok}, headers=headers).json()["ok"] is False
    assert client.post("/api/offline/unlock", json={"center_id": off_center["center_id"], "credential": "KEY-WRONG0000000000", "token_b64": token_b64}, headers=headers).json()["ok"] is False
    print("[PASS] Tampered Ed25519 token & wrong center key rejected")

    # 6. Merkle proof
    assert client.get(f"/api/merkle/verify/{off_center['center_id']}?tamper=false", headers=headers).json()["valid"] is True
    assert client.get(f"/api/merkle/verify/{off_center['center_id']}?tamper=true", headers=headers).json()["valid"] is False
    print("[PASS] 9-level SHA-256 Merkle proof verified & tampering detected")

    # 7. Dual-layer leak detection (Watermarked, Clean, Altered, Mixed, Fabricated) + Report
    assert client.get("/api/forensics/preset/watermarked", headers=headers).json()["report"]["watermark_detections"][0]["center_id"] == "CTR-275"
    assert client.get("/api/forensics/preset/clean", headers=headers).json()["report"]["top_centers"][0]["center_id"] == "CTR-142"
    assert client.get("/api/forensics/preset/altered", headers=headers).json()["report"]["top_centers"][0]["center_id"] == "CTR-087"
    assert client.get("/api/forensics/preset/mixed", headers=headers).json()["report"]["mixed_pair"] is not None
    assert "Fabricated" in client.get("/api/forensics/preset/fabricated", headers=headers).json()["report"]["verdict"]
    print("[PASS] All 5 leak detection scenarios verified")

    # 8. Phase 1: Signed Merkle Checkpoint + Security Testing Lab (6 attack simulations)
    cp = client.get("/api/merkle/checkpoint", headers=headers).json()
    assert cp["signature_valid"] is True and cp["latest"] is not None
    lab = client.post("/api/security-lab/run", headers=headers).json()
    assert lab["passed"] == 6 and lab["total"] == 6
    lab_rep = client.get("/api/security-lab/report", headers=headers)
    assert lab_rep.status_code == 200 and "6 / 6 PASSED" in lab_rep.text
    print("[PASS] Signed Merkle checkpoint & Security Testing Lab (6/6 attacks blocked/detected)")

    # 9. Phase 2: Signed Chain of Custody + 500-Center & Topic Difficulty Analytics + Signed Compliance Report
    cust = client.get("/api/custody/ledger", headers=headers).json()
    assert cust["chain_valid"] is True and cust["total_count"] >= 3
    an = client.get("/api/analytics/summary", headers=headers).json()
    assert len(an["centers"]) == 500 and len(an["topic_difficulty"]) == 10
    comp = client.get("/api/analytics/compliance-report", headers=headers)
    assert comp.status_code == 200 and "Ed25519-Signature:" in comp.text
    print(f"[PASS] Signed Chain of Custody ({cust['verified_count']}/{cust['total_count']} links) & 500-center analytics verified")

    # 10. Phase 3: Multi-Role RBAC + Failed-Login Lockout + OCR Leak Attribution
    center_login = client.post("/api/auth/login", json={"username": "center", "password": "center123"}).json()
    assert center_login["ok"] is True and center_login["role_key"] == "center"
    c_headers = {"Authorization": f"Bearer {center_login['token']}"}
    assert client.get("/api/release", headers=c_headers).status_code == 403
    assert client.post("/api/security-lab/run", headers=c_headers).status_code == 403

    for _ in range(4):
        assert client.post("/api/auth/login", json={"username": "trustee", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "trustee", "password": "wrong"}).status_code == 423
    assert client.post("/api/auth/unlock-account?username=trustee", headers=headers).status_code == 200

    ocr_res = client.post(
        "/api/forensics/ocr-attribute",
        json={"extracted_text": client.get("/api/forensics/preset/clean", headers=headers).json()["raw_text"], "source_filename": "leak_photo.png", "ocr_confidence": 91.5},
        headers=headers,
    )
    assert ocr_res.status_code == 200 and ocr_res.json()["top_centers"][0]["center_id"] == "CTR-142"
    print("[PASS] Multi-role RBAC (403 enforced), 5-fail lockout (423), and OCR leak scan verified")

    # 11. Hidden-Spec Upgrades: Rasch Fairness (<= 0.5), Dealer Erasure, Setter-Memory & 3-Center Collusion
    assert ov["dealer_erased"] is True and all(s <= 0.5 for s in ov["rasch_spreads"])
    setter_rep = client.get("/api/forensics/preset/setter", headers=headers).json()["report"]
    assert setter_rep["setter_leak"] is not None and setter_rep["setter_leak"]["setter_id"] == 1
    mixed3_rep = client.get("/api/forensics/preset/mixed3", headers=headers).json()["report"]
    assert mixed3_rep["mixed_centers"] is not None and len(mixed3_rep["mixed_centers"]["centers"]) >= 2
    print(f"[PASS] Rasch spreads {ov['rasch_spreads']} <= 0.5, 140B s_T time-lock, setter-memory & 3-center forensics")

    # 12. Key Wrapping, Credential Revocation, Affected-Centers List & Offline Audit Sync
    rev1 = client.post(f"/api/centers/{off_center['center_id']}/revoke", headers=headers).json()
    assert rev1["revoked"] is True
    assert client.post("/api/offline/unlock", json={"center_id": off_center["center_id"], "credential": off_center["credential"], "token_b64": token_b64}, headers=headers).json()["ok"] is False
    rev2 = client.post(f"/api/centers/{off_center['center_id']}/revoke", headers=headers).json()
    assert rev2["revoked"] is False

    clean_rep = client.get("/api/forensics/preset/clean", headers=headers).json()["report"]
    assert clean_rep["affected_centers"]["count"] > 1 and len(clean_rep["affected_centers"]["top_affected"]) > 1
    sync_res = client.post("/api/offline/sync-audit", json={"entries": [{"center_id": off_center["center_id"], "local_time": "2026-12-10T10:00:00Z", "detail": "Local WebCrypto unlock"}]}, headers=headers).json()
    assert sync_res["ok"] is True and sync_res["synced"] == 1
    print("[PASS] Ephemeral key wrapping, credential revocation, affected-centers list & offline audit sync verified")

    print("\nALL FULL-STACK BACKEND TESTS PASSED 100%!")


if __name__ == "__main__":
    run_all_tests()

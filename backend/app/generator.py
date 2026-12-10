"""
Constrained adaptive paper generator for Ghost Paper:
- 3,000 questions across 10 topics; 40 setters with 75 items each
- 500 examination centers; 20% (100) offline at release time
- 90 questions per paper; 9 per topic; 1 mark each; strict <= 6 per setter
- Each center's paper encrypted with AES-256-GCM using HKDF(MasterSecret, CenterCredential)
- Master release secret split 3-of-5 via GF(256) Shamir's Secret Sharing
- All 500 assignments committed to a SHA-256 Merkle Tree
"""
import base64
import json
import math
import os
import random
from typing import Dict, List

from .crypto_engine import (
    build_merkle_tree,
    derive_center_aes_key,
    encrypt_paper_aes_gcm,
    generate_ed25519_keypair,
    sha256_hex,
    shamir_split,
)
from .db import get_conn

TOPICS = [
    "Cryptography",
    "Network Security",
    "Operating Systems",
    "Distributed Systems",
    "Database Internals",
    "Algorithms & Graphs",
    "Cloud Architecture",
    "Web Security",
    "Computer Architecture",
    "Probability & Logic",
]

TOPIC_STEMS = {
    "Cryptography": [
        "Analyze AES-GCM nonce reuse in",
        "Compute modular inverse for RSA parameter",
        "Evaluate SHA-256 Merkle collision resistance in",
        "Compare Ed25519 vs ECDSA signing latency on",
        "Derive Shamir threshold polynomial recovery for",
    ],
    "Network Security": [
        "Inspect TLS 1.3 handshake downgrade defense for",
        "Mitigate BGP prefix hijacking across",
        "Detect SYN flood anomalies using eBPF on",
        "Validate DNSSEC chain-of-trust signatures for",
        "Configure mutual TLS zero-trust policies in",
    ],
    "Operating Systems": [
        "Resolve priority inversion in real-time scheduler for",
        "Calculate page-table TLB miss penalty under",
        "Prevent TOCTOU race condition in kernel syscall",
        "Analyze copy-on-write fork memory overhead on",
        "Design deadlock avoidance bank-algorithm state for",
    ],
    "Distributed Systems": [
        "Verify Raft leader election safety under partition in",
        "Measure Paxos quorum intersection latency across",
        "Compare vector clocks vs Lamport timestamps for",
        "Design idempotent exactly-once message delivery in",
        "Evaluate Byzantine fault tolerance threshold for",
    ],
    "Database Internals": [
        "Optimize B+ tree split amplification during",
        "Resolve MVCC snapshot isolation write-skew in",
        "Compute WAL checkpoint recovery time for",
        "Analyze LSM-tree compaction read amplification on",
        "Prevent phantom reads under serializable locking for",
    ],
    "Algorithms & Graphs": [
        "Find minimum cut capacity using Dinic algorithm on",
        "Compute shortest path with negative weights in",
        "Analyze amortized Fibonacci heap decrease-key for",
        "Construct strongly connected components using Tarjan on",
        "Solve weighted interval scheduling via DP for",
    ],
    "Cloud Architecture": [
        "Design multi-region active-active failover for",
        "Calculate cold-start tail latency in serverless",
        "Enforce least-privilege IAM role boundaries across",
        "Evaluate Kubernetes pod disruption budgets during",
        "Architect KMS envelope encryption rotation for",
    ],
    "Web Security": [
        "Neutralize DOM-based XSS payload injection in",
        "Enforce SameSite cookie CSRF mitigation for",
        "Audit SSRF cloud metadata endpoint isolation on",
        "Verify JWT RS256 key-confusion vulnerability in",
        "Implement strict Content-Security-Policy nonce for",
    ],
    "Computer Architecture": [
        "Calculate branch misprediction pipeline flush cost on",
        "Analyze MESI cache coherence invalidation traffic in",
        "Evaluate Spectre speculative execution barrier on",
        "Compute memory bandwidth saturation for SIMD",
        "Optimize L1 set-associative cache conflict misses in",
    ],
    "Probability & Logic": [
        "Compute Bayesian posterior leak probability given",
        "Evaluate Shannon entropy of watermarked choice set",
        "Apply Chernoff bound to rare collision events in",
        "Calculate Markov chain stationary distribution for",
        "Verify first-order predicate tautology equivalence in",
    ],
}

CONTEXT_NOUNS = [
    "cluster node alpha",
    "edge gateway proxy",
    "air-gapped vault",
    "distributed ledger shard",
    "high-load exam portal",
    "federated identity broker",
    "hardware enclave module",
    "autonomous sensor mesh",
    "zero-knowledge prover",
    "regional relay station",
    "immutable audit log",
    "multi-tenant container",
    "offline verification kiosk",
    "encrypted storage block",
    "replicated state machine",
]

TRUSTEE_ROSTER = [
    (1, "Dr. Kavitha Rao", "Chief Exam Controller"),
    (2, "Arjun Menon", "Lead Security Auditor"),
    (3, "Prof. R. Deshmukh", "Academic Dean"),
    (4, "Meera Nair", "State Oversight Officer"),
    (5, "Vikram Kulkarni", "Independent Cryptographer"),
]


def generate_full_ecosystem(seed: int = 202614, exam_id: str = "VX14") -> Dict:
    rng = random.Random(seed)

    # 1. Build 3,000 questions: 40 setters x 75 items across 10 topics (300/topic)
    questions: List[Dict] = []
    by_topic: List[List[Dict]] = [[] for _ in range(10)]
    q_num = 1
    for setter_id in range(1, 41):
        for k in range(75):
            topic_idx = (setter_id + k) % 10
            topic = TOPICS[topic_idx]
            stems = TOPIC_STEMS[topic]
            stem = stems[(q_num + k) % len(stems)]
            noun = CONTEXT_NOUNS[(q_num * 7 + setter_id) % len(CONTEXT_NOUNS)]
            difficulty = round(25 + rng.random() * 50)
            code = f"Q-{q_num:04d}"
            text = f"{stem} {noun} (variant #{100 + ((q_num * 13) % 899)}, param={(q_num % 19) + 2})"
            q = {
                "id": q_num - 1,
                "code": code,
                "topic_idx": topic_idx,
                "topic": topic,
                "setter_id": setter_id,
                "difficulty": difficulty,
                "text": text,
            }
            questions.append(q)
            by_topic[topic_idx].append(q)
            q_num += 1

    # 2. Generate 32-byte master secret m (split 3-of-5, then erased; only master_hash stored)
    #    + 32-byte Trusted Time-Service secret s_T (released only at T)
    master_secret = os.urandom(32)
    master_hash = sha256_hex(master_secret)
    time_secret = os.urandom(32)
    shamir_shares = shamir_split(master_secret, threshold=3, shares=5)
    ed_priv, ed_pub = generate_ed25519_keypair()

    # Precompute Rasch 1PL probabilities at theta = -1, 0, +1 for all 3,000 questions
    def _rasch_p(theta: float, diff: float) -> float:
        b = (diff - 50.0) / 15.0
        return 1.0 / (1.0 + math.exp(-(theta - b)))

    for q in questions:
        q["r_m1"] = _rasch_p(-1.0, q["difficulty"])
        q["r_0"] = _rasch_p(0.0, q["difficulty"])
        q["r_p1"] = _rasch_p(1.0, q["difficulty"])

    target_r_m1 = sum(q["r_m1"] for q in questions) / len(questions) * 90.0
    target_r_0 = sum(q["r_0"] for q in questions) / len(questions) * 90.0
    target_r_p1 = sum(q["r_p1"] for q in questions) / len(questions) * 90.0
    rasch_m1_all = []
    rasch_0_all = []
    rasch_p1_all = []

    # 3. Generate 500 distinct difficulty-balanced papers (9/topic, <=6/setter) + AES-256-GCM encrypt
    centers_rows = []
    leaf_hashes: List[str] = []

    for c in range(500):
        is_offline = 1 if (c % 5 == 4) else 0
        center_id = f"CTR-{c + 1:03d}"
        setter_counts = [0] * 41
        picked_ids: List[int] = []
        diff_sum = 0

        for t in range(10):
            pool = by_topic[t]
            used_in_topic = set()
            for _slot in range(9):
                target_mean = 50.0
                needed = (len(picked_ids) + 1) * target_mean - diff_sum
                best_q = None
                best_score = float("inf")
                for _attempt in range(18):
                    cand = pool[rng.randrange(len(pool))]
                    if cand["id"] in used_in_topic:
                        continue
                    if setter_counts[cand["setter_id"]] >= 6:
                        continue
                    score = abs(cand["difficulty"] - needed) + setter_counts[cand["setter_id"]] * 2.5 + rng.random() * 3.0
                    if score < best_score:
                        best_score = score
                        best_q = cand
                if best_q is None:
                    for cand in pool:
                        if cand["id"] not in used_in_topic and setter_counts[cand["setter_id"]] < 6:
                            best_q = cand
                            break
                used_in_topic.add(best_q["id"])
                setter_counts[best_q["setter_id"]] += 1
                picked_ids.append(best_q["id"])
                diff_sum += best_q["difficulty"]

        # Swap-based Rasch fairness balancing across theta = -1, 0, +1 (target spread <= 0.5)
        e_m1 = sum(questions[qid]["r_m1"] for qid in picked_ids)
        e_0 = sum(questions[qid]["r_0"] for qid in picked_ids)
        e_p1 = sum(questions[qid]["r_p1"] for qid in picked_ids)
        picked_set = set(picked_ids)

        def _rasch_err(em1: float, e0: float, ep1: float) -> float:
            return (em1 - target_r_m1) ** 2 + (e0 - target_r_0) ** 2 + (ep1 - target_r_p1) ** 2

        cur_err = _rasch_err(e_m1, e_0, e_p1)
        for _swap in range(600):
            if max(abs(e_m1 - target_r_m1), abs(e_0 - target_r_0), abs(e_p1 - target_r_p1)) <= 0.08:
                break
            pos = rng.randrange(90)
            old_q = questions[picked_ids[pos]]
            cand = by_topic[old_q["topic_idx"]][rng.randrange(len(by_topic[old_q["topic_idx"]]))]
            if cand["id"] in picked_set:
                continue
            if cand["setter_id"] != old_q["setter_id"] and setter_counts[cand["setter_id"]] >= 6:
                continue
            nm1 = e_m1 - old_q["r_m1"] + cand["r_m1"]
            n0 = e_0 - old_q["r_0"] + cand["r_0"]
            np1 = e_p1 - old_q["r_p1"] + cand["r_p1"]
            new_err = _rasch_err(nm1, n0, np1)
            if new_err < cur_err:
                picked_set.remove(old_q["id"])
                picked_set.add(cand["id"])
                setter_counts[old_q["setter_id"]] -= 1
                setter_counts[cand["setter_id"]] += 1
                picked_ids[pos] = cand["id"]
                diff_sum = diff_sum - old_q["difficulty"] + cand["difficulty"]
                e_m1, e_0, e_p1, cur_err = nm1, n0, np1, new_err

        rasch_m1_all.append(e_m1)
        rasch_0_all.append(e_0)
        rasch_p1_all.append(e_p1)
        mean_diff = round(diff_sum / 90.0, 2)
        max_setter = max(setter_counts[1:])
        distinct_setters = sum(1 for s in setter_counts[1:] if s > 0)

        credential = f"KEY-{sha256_hex(f'CRED|{center_id}|{seed}')[:16].upper()}"
        watermark_perm = sha256_hex(f"WM|{center_id}|{seed}")[:8]
        paper_hash = sha256_hex(f"{center_id}|{','.join(map(str, picked_ids))}|{watermark_perm}")

        # Real AES-256-GCM encryption of this center's paper payload
        paper_payload = json.dumps(
            {
                "exam_id": exam_id,
                "center_id": center_id,
                "watermark_perm": watermark_perm,
                "question_ids": picked_ids,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        rng.shuffle(picked_ids)  # Per-center question order fingerprint
        paper_hash = sha256_hex(f"{center_id}|{','.join(map(str, picked_ids))}|{watermark_perm}")
        paper_payload = json.dumps(
            {
                "exam_id": exam_id,
                "center_id": center_id,
                "watermark_perm": watermark_perm,
                "question_ids": picked_ids,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        paper_key = os.urandom(32)  # Ephemeral AES-256 key per paper
        aad = f"{exam_id}|{center_id}".encode("utf-8")
        nonce, ciphertext = encrypt_paper_aes_gcm(paper_key, paper_payload, aad)
        center_kek = derive_center_aes_key(master_secret, credential, center_id, exam_id, time_secret=time_secret)
        key_nonce, wrapped_key = encrypt_paper_aes_gcm(center_kek, paper_key, aad)

        leaf_hashes.append(sha256_hex(f"LEAF|{center_id}|{paper_hash}"))
        centers_rows.append(
            (
                c,
                center_id,
                is_offline,
                json.dumps(picked_ids),
                mean_diff,
                max_setter,
                distinct_setters,
                credential,
                watermark_perm,
                paper_hash,
                nonce.hex(),
                base64.b64encode(ciphertext).decode("ascii"),
                0,
                0,
                key_nonce.hex(),
                base64.b64encode(wrapped_key).decode("ascii"),
            )
        )

    merkle_root, merkle_levels = build_merkle_tree(leaf_hashes)

    # 4. Persist atomically to SQLite
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM questions")
    cur.execute("DELETE FROM centers")
    cur.execute("DELETE FROM trustees")
    cur.execute("DELETE FROM exam_meta")

    cur.executemany(
        "INSERT INTO questions (id, code, topic_idx, topic, setter_id, difficulty, text) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(q["id"], q["code"], q["topic_idx"], q["topic"], q["setter_id"], q["difficulty"], q["text"]) for q in questions],
    )
    cur.executemany(
        """
        INSERT INTO centers (
            idx, center_id, offline, question_ids_json, mean_diff, max_setter,
            distinct_setters, credential, watermark_perm, paper_hash, nonce_hex, ciphertext_b64, unlocked,
            revoked, key_nonce_hex, wrapped_key_b64
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        centers_rows,
    )
    cur.executemany(
        "INSERT INTO trustees (id, name, role, share_x, share_hex, approved) VALUES (?, ?, ?, ?, ?, 0)",
        [
            (tid, name, role, shamir_shares[i][0], shamir_shares[i][1].hex())
            for i, (tid, name, role) in enumerate(TRUSTEE_ROSTER)
        ],
    )
    r_spread_m1 = round(max(rasch_m1_all) - min(rasch_m1_all), 3)
    r_spread_0 = round(max(rasch_0_all) - min(rasch_0_all), 3)
    r_spread_p1 = round(max(rasch_p1_all) - min(rasch_p1_all), 3)

    cur.execute(
        """
        INSERT INTO exam_meta (
            id, exam_id, seed, merkle_root, merkle_levels_json,
            ed25519_priv_hex, ed25519_pub_hex, time_window_open, release_token_b64, release_token_bytes,
            master_hash, time_secret_hex, rasch_spread_m1, rasch_spread_0, rasch_spread_p1
        ) VALUES (1, ?, ?, ?, ?, ?, ?, 1, '', 0, ?, ?, ?, ?, ?)
        """,
        (
            exam_id, seed, merkle_root, json.dumps(merkle_levels),
            ed_priv.hex(), ed_pub.hex(), master_hash, time_secret.hex(),
            r_spread_m1, r_spread_0, r_spread_p1,
        ),
    )
    conn.commit()
    conn.close()

    return {"exam_id": exam_id, "seed": seed, "merkle_root": merkle_root, "centers": 500, "questions": 3000, "rasch_spreads": [r_spread_m1, r_spread_0, r_spread_p1]}

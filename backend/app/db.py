"""
SQLite persistence layer for Ghost Paper.
Stores the 3,000-question bank, 500 encrypted center papers, 5 trustees with
GF(256) Shamir shares, Ed25519 release keypair, Merkle tree root, and
live security/leak detection events.
"""
import os
import sqlite3
from pathlib import Path

DB_PATH = os.environ.get("GHOST_DB_PATH", str(Path(__file__).resolve().parent.parent / "data" / "ghost_paper.db"))


def get_conn() -> sqlite3.Connection:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS exam_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            exam_id TEXT NOT NULL,
            seed INTEGER NOT NULL,
            merkle_root TEXT NOT NULL,
            merkle_levels_json TEXT NOT NULL,
            ed25519_priv_hex TEXT NOT NULL,
            ed25519_pub_hex TEXT NOT NULL,
            time_window_open INTEGER NOT NULL DEFAULT 1,
            release_token_b64 TEXT DEFAULT '',
            release_token_bytes INTEGER DEFAULT 0,
            master_hash TEXT DEFAULT '',
            time_secret_hex TEXT DEFAULT '',
            rasch_spread_m1 REAL DEFAULT 0,
            rasch_spread_0 REAL DEFAULT 0,
            rasch_spread_p1 REAL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS questions (
            id INTEGER PRIMARY KEY,
            code TEXT NOT NULL,
            topic_idx INTEGER NOT NULL,
            topic TEXT NOT NULL,
            setter_id INTEGER NOT NULL,
            difficulty INTEGER NOT NULL,
            text TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS centers (
            idx INTEGER PRIMARY KEY,
            center_id TEXT UNIQUE NOT NULL,
            offline INTEGER NOT NULL,
            question_ids_json TEXT NOT NULL,
            mean_diff REAL NOT NULL,
            max_setter INTEGER NOT NULL,
            distinct_setters INTEGER NOT NULL,
            credential TEXT NOT NULL,
            watermark_perm TEXT NOT NULL,
            paper_hash TEXT NOT NULL,
            nonce_hex TEXT NOT NULL,
            ciphertext_b64 TEXT NOT NULL,
            unlocked INTEGER NOT NULL DEFAULT 0,
            revoked INTEGER NOT NULL DEFAULT 0,
            key_nonce_hex TEXT DEFAULT '',
            wrapped_key_b64 TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS trustees (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            role TEXT NOT NULL,
            share_x INTEGER NOT NULL,
            share_hex TEXT NOT NULL,
            approved INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            center_id TEXT DEFAULT '',
            message TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS used_tokens (
            token_id TEXT PRIMARY KEY,
            center_id TEXT NOT NULL,
            used_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS merkle_checkpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            exam_id TEXT NOT NULL,
            seed INTEGER NOT NULL,
            merkle_root TEXT NOT NULL,
            signature_hex TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS custody_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            stage TEXT NOT NULL,
            actor TEXT NOT NULL,
            center_id TEXT DEFAULT '',
            summary TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL,
            signature_hex TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    existing_cols = {r[1] for r in cur.execute("PRAGMA table_info(exam_meta)").fetchall()}
    c_cols = {r[1] for r in cur.execute("PRAGMA table_info(centers)").fetchall()}
    for col, col_def in [
        ("revoked", "INTEGER NOT NULL DEFAULT 0"),
        ("key_nonce_hex", "TEXT DEFAULT ''"),
        ("wrapped_key_b64", "TEXT DEFAULT ''"),
    ]:
        if col not in c_cols:
            cur.execute(f"ALTER TABLE centers ADD COLUMN {col} {col_def}")
    for col, col_def in [
        ("master_hash", "TEXT DEFAULT ''"),
        ("time_secret_hex", "TEXT DEFAULT ''"),
        ("rasch_spread_m1", "REAL DEFAULT 0"),
        ("rasch_spread_0", "REAL DEFAULT 0"),
        ("rasch_spread_p1", "REAL DEFAULT 0"),
    ]:
        if col not in existing_cols:
            cur.execute(f"ALTER TABLE exam_meta ADD COLUMN {col} {col_def}")
    conn.commit()
    conn.close()

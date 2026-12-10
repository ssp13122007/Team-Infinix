# Ghost Paper — VertechX 14.0 Full-Stack Examination Security Architecture

## Quick Start (Docker Compose)
```bash
cd ghost-paper-fullstack
docker compose down -v
docker compose up --build
```
- **Web Portal:** `http://localhost:8080`
- **Swagger API Docs:** `http://localhost:8000/docs`

### Demo Accounts (Multi-Role RBAC + 5-Fail Lockout)
- **Admin:** `admin` / `admin` (all 8 tabs)
- **Trustee:** `trustee` / `trustee123` (Overview, 3-of-5 Release, Custody & Analytics)
- **Center Officer:** `center` / `center123` (Overview, Offline & Merkle)
- **Forensic Auditor:** `auditor` / `auditor123` (Overview, Leak Detection, Threat Feed, Security Lab, Custody & Analytics)

## Cryptographic Design & Key Hierarchy
1. **Per-Exam Fresh Keys:** Every exam generation creates a fresh 32-byte master secret `m`, fresh 32-byte time-service secret `s_T`, fresh `Ed25519` authority keypair, and unique `12-byte` AES-GCM nonces.
2. **Dealer Erasure:** `m` is split 3-of-5 via `GF(256)` Shamir's Secret Sharing and erased; only `sha256(m)` (`master_hash`) is retained to verify reconstructed trustee shares.
3. **Ephemeral Paper Key Wrapping:** Each center's 90-question paper (with per-center question order & option-order shuffling) is encrypted with a random 32-byte `paper_key`, which is wrapped under `center_kek = HKDF-SHA256(m || s_T || center_credential)` with AAD `exam_id|center_id`.
4. **140-Byte Offline Release Token:** `4B ExamID + 4B ValidFrom + 4B ValidUntil + 32B m + 32B s_T + 64B Ed25519 Sig = 140 bytes (<= 200B SMS/QR limit)`.

## Declared Trust Assumptions & Limitations
- **Authority Key Holder:** The single `Ed25519` signing key is held by the Exam Controller's signing HSM; anyone unable to forge it cannot rewrite Merkle checkpoints or release tokens.
- **Credential Provisioning:** Center hardware credentials are generated and provisioned out-of-band by the exam authority server and can be revoked at any time.
- **Quorum & Time-Lock:** Secure assuming `<= 2` corrupt trustees, an honest time service releasing `s_T` only at `T`, and dealer erasure.
- **Cross-Center Exposure:** A full 90-question leak exposes ~2.8% average pairwise overlap across other centers; the Forensic Engine lists all affected centers for targeted re-exams.

## Suggested Team Roles (VertechX 14.0)
- **Cryptography & Key Management:** `crypto_engine.py`, Shamir 3-of-5, `s_T` time-lock, key wrapping, Merkle checkpoints.
- **Fairness & Paper Generation:** `generator.py`, Rasch 1PL logit balancing (`spread <= 0.50` at `theta = -1, 0, +1`), setter cap `<= 6`.
- **Forensics & Attribution:** `forensics.py`, MAC'd zero-width watermarks, Bayesian noise model, 3-center cover, setter-memory detection, OCR.
- **Backend, Docker & Dashboard:** `main.py`, `db.py`, `frontend/index.html`, RBAC, Security Lab, Chain of Custody.

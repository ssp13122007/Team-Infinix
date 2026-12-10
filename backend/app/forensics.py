"""
Dual-Layer Evidence-Based Leak Detection & Attribution Engine:
- Layer 1: Invisible Zero-Width Unicode Watermark extraction (100% deterministic when digital text is copied)
- Layer 2: Synonym-normalized + character 3-gram + Jaccard fuzzy matching + Bayesian log-likelihood across 500 centers
- Greedy 2-center set cover for mixed-source spliced leaks
- Actionable containment recommendations & uncertainty/fabricated-content reporting
"""
import json
import math
import re
from collections import Counter
from typing import Dict, List, Optional, Set

from .crypto_engine import decode_zero_width_watermarks
from .db import get_conn

SYNONYM_MAP = {
    "check": "analyze",
    "inspect": "analyze",
    "examine": "analyze",
    "find": "compute",
    "calculate": "compute",
    "determine": "compute",
    "solve": "compute",
    "test": "evaluate",
    "assess": "evaluate",
    "measure": "evaluate",
    "case": "variant",
    "version": "variant",
    "mod": "variant",
    "stop": "prevent",
    "block": "prevent",
    "fix": "resolve",
}


def tokenize(text: str) -> Set[str]:
    clean = re.sub(r"[\u200b\u200c\u200d]", "", text)
    words = re.sub(r"[^a-z0-9\s]", " ", clean.lower()).split()
    return {SYNONYM_MAP.get(w, w) for w in words if len(w) >= 3}


def char_trigrams(text: str) -> Set[str]:
    clean = re.sub(r"[^a-z0-9]", "", re.sub(r"[\u200b\u200c\u200d]", "", text).lower())
    if len(clean) < 3:
        return set()
    return {clean[i : i + 3] for i in range(len(clean) - 2)}


def analyze_leak_text(raw_text: str) -> Dict:
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        return {"error": "No leaked text lines provided."}

    conn = get_conn()
    q_rows = conn.execute("SELECT id, code, setter_id, text FROM questions").fetchall()
    c_rows = conn.execute("SELECT idx, center_id, question_ids_json FROM centers ORDER BY idx").fetchall()
    conn.close()

    center_by_idx = {r["idx"]: r["center_id"] for r in c_rows}

    # Layer 1: Scan for invisible zero-width watermarks
    wm_counter: Counter = Counter()
    for ln in lines:
        for c_idx in decode_zero_width_watermarks(ln):
            if c_idx in center_by_idx:
                wm_counter[center_by_idx[c_idx]] += 1

    watermark_detections = [
        {"center_id": cid, "count": cnt}
        for cid, cnt in wm_counter.most_common()
    ]

    questions = [
        {
            "id": r["id"],
            "code": r["code"],
            "setter_id": r["setter_id"],
            "text": r["text"],
            "tokens": tokenize(r["text"]),
            "trigrams": char_trigrams(r["text"]),
        }
        for r in q_rows
    ]
    q_by_id = {q["id"]: q for q in questions}

    line_results = []
    matched = []
    for line in lines:
        clean_display = re.sub(r"[\u200b\u200c\u200d]", "", line)
        line_wms = [center_by_idx[i] for i in decode_zero_width_watermarks(line) if i in center_by_idx]

        code_match = re.search(r"Q-(\d{4})", clean_display, flags=re.IGNORECASE)
        if code_match:
            qid = int(code_match.group(1)) - 1
            if qid in q_by_id:
                q = q_by_id[qid]
                res = {
                    "line": clean_display,
                    "matched_code": q["code"],
                    "matched_id": q["id"],
                    "similarity": 0.99,
                    "status": "exact",
                    "watermark_center": line_wms[0] if line_wms else None,
                }
                line_results.append(res)
                matched.append(res)
                continue

        ltoks = tokenize(line)
        ltris = char_trigrams(line)
        if not ltoks and not ltris:
            line_results.append({
                "line": clean_display,
                "matched_code": None,
                "matched_id": None,
                "similarity": 0.0,
                "status": "fabricated",
                "watermark_center": line_wms[0] if line_wms else None,
            })
            continue

        best_q: Optional[Dict] = None
        best_sim = 0.0
        for q in questions:
            inter = len(ltoks & q["tokens"])
            word_sim = inter / (len(ltoks) + len(q["tokens"]) - inter) if inter > 0 else 0.0
            # Blend in trigram similarity when word overlap exists or text is typo-heavy
            if word_sim >= 0.20 or (len(ltris) >= 12 and len(ltoks) >= 3):
                tri_inter = len(ltris & q["trigrams"])
                tri_sim = tri_inter / (len(ltris) + len(q["trigrams"]) - tri_inter) if tri_inter > 0 else 0.0
                sim = max(word_sim, 0.45 * word_sim + 0.55 * tri_sim)
            else:
                sim = word_sim
            if sim > best_sim:
                best_sim = sim
                best_q = q

        if best_q and best_sim >= 0.72:
            res = {
                "line": clean_display,
                "matched_code": best_q["code"],
                "matched_id": best_q["id"],
                "similarity": round(best_sim, 3),
                "status": "exact",
                "watermark_center": line_wms[0] if line_wms else None,
            }
            line_results.append(res)
            matched.append(res)
        elif best_q and best_sim >= 0.34:
            res = {
                "line": clean_display,
                "matched_code": best_q["code"],
                "matched_id": best_q["id"],
                "similarity": round(best_sim, 3),
                "status": "altered",
                "watermark_center": line_wms[0] if line_wms else None,
            }
            line_results.append(res)
            matched.append(res)
        else:
            line_results.append({
                "line": clean_display,
                "matched_code": None,
                "matched_id": None,
                "similarity": round(best_sim, 3),
                "status": "fabricated",
                "watermark_center": line_wms[0] if line_wms else None,
            })

    fabricated_count = len(line_results) - len(matched)
    if not matched and not watermark_detections:
        return {
            "line_results": line_results,
            "matched_count": 0,
            "fabricated_count": fabricated_count,
            "watermark_detections": [],
            "detection_layer": "None (No Match)",
            "verdict": "Fabricated / No Bank Match",
            "verdict_tone": "rose",
            "uncertainty": "Very High — 0 leaked lines matched the 3,000-question bank or any digital watermark.",
            "containment_action": "Do NOT cancel the exam. Flag this leak as a probable hoax/decoy and monitor social channels.",
            "top_centers": [],
            "mixed_pair": None,
            "affected_centers": {"count": 0, "top_affected": []},
        }

    centers = [
        {"idx": r["idx"], "center_id": r["center_id"], "qset": set(json.loads(r["question_ids_json"]))}
        for r in c_rows
    ]

    p_hit = 0.88
    p_miss = 0.025
    scored = []
    for c in centers:
        hits = 0
        ll = 0.0
        for m in matched:
            if m["matched_id"] in c["qset"]:
                hits += 1
                ll += math.log(p_hit * m["similarity"] + 0.05)
            else:
                ll += math.log(p_miss)
        wm_hits = wm_counter.get(c["center_id"], 0)
        if wm_hits > 0:
            ll += wm_hits * 6.0
        scored.append({"center": c, "hits": hits, "log_lik": ll})

    scored.sort(key=lambda x: x["log_lik"], reverse=True)
    max_ll = scored[0]["log_lik"]
    exps = [math.exp(s["log_lik"] - max_ll) for s in scored]
    sum_exp = sum(exps)

    denom = max(1, len(matched))
    top_centers = [
        {
            "center_id": scored[i]["center"]["center_id"],
            "idx": scored[i]["center"]["idx"],
            "hits": scored[i]["hits"],
            "coverage": round(scored[i]["hits"] / denom * 100.0, 1),
            "posterior": round(exps[i] / sum_exp * 100.0, 1),
        }
        for i in range(min(6, len(scored)))
    ]

    top1 = top_centers[0]
    top2 = top_centers[1] if len(top_centers) > 1 else None
    top1_qset = scored[0]["center"]["qset"]

    # Up to 3-center greedy set cover for multi-center collusion
    mixed_pair = None
    mixed_centers = None
    if top1["hits"] < len(matched) and len(matched) >= 4:
        covered_ids = {m["matched_id"] for m in matched if m["matched_id"] in top1_qset}
        chosen = [{"center_id": top1["center_id"], "hits": len(covered_ids)}]
        used_idxs = {top1["idx"]}
        for _step in range(2):  # up to 2 additional centers (total <= 3)
            uncovered = [m for m in matched if m["matched_id"] not in covered_ids]
            if not uncovered:
                break
            best_c = None
            best_new = []
            for c in centers:
                if c["idx"] in used_idxs:
                    continue
                newly = [u["matched_id"] for u in uncovered if u["matched_id"] in c["qset"]]
                if len(newly) > len(best_new):
                    best_new = newly
                    best_c = c
            if best_c and len(best_new) >= 2:
                used_idxs.add(best_c["idx"])
                covered_ids.update(best_new)
                chosen.append({"center_id": best_c["center_id"], "hits": len(best_new)})
            else:
                break
        cov_pct = round(len(covered_ids) / len(matched) * 100.0, 1)
        if len(chosen) >= 2 and cov_pct >= 80.0:
            mixed_centers = {"centers": chosen, "combined_coverage": cov_pct}
            mixed_pair = {
                "primary_id": chosen[0]["center_id"],
                "primary_hits": chosen[0]["hits"],
                "secondary_id": " + ".join(ch["center_id"] for ch in chosen[1:]),
                "secondary_hits": sum(ch["hits"] for ch in chosen[1:]),
                "combined_coverage": cov_pct,
            }

    # Setter-memory leak check: all/most matched items from 1 setter & no <=3-center cover
    setter_counts_matched = Counter(q_by_id[m["matched_id"]]["setter_id"] for m in matched)
    top_setter_id, top_setter_hits = setter_counts_matched.most_common(1)[0]
    setter_leak = None
    if len(matched) >= 4 and (top_setter_hits / len(matched)) >= 0.85:
        if len(matched) > 6 or (top1["hits"] < len(matched) and mixed_centers is None):
            setter_leak = {
                "setter_id": top_setter_id,
                "hits": top_setter_hits,
                "total_matched": len(matched),
            }

    detection_layer = "Layer 2 (Fuzzy + Bayesian)"
    verdict = "High-Confidence Single-Center Attribution"
    verdict_tone = "emerald"
    uncertainty = (
        f"Low uncertainty — {top1['center_id']} explains {top1['hits']}/{len(matched)} "
        f"matched questions ({top1['posterior']}% posterior probability)."
    )
    containment_action = (
        f"Isolate {top1['center_id']}, revoke its hardware credential, verify its Merkle proof, "
        f"and continue the exam safely at the other 499 centers."
    )

    if len(watermark_detections) == 1 and fabricated_count / len(line_results) < 0.5:
        wm_cid = watermark_detections[0]["center_id"]
        wm_cnt = watermark_detections[0]["count"]
        detection_layer = "Layer 1 (Invisible Watermark) + Layer 2"
        verdict = f"Watermark-Confirmed Leak ({wm_cid})"
        verdict_tone = "emerald"
        uncertainty = (
            f"Zero ambiguity — invisible zero-width watermark decoded {wm_cnt}x "
            f"pointing directly to {wm_cid}, corroborated by Bayesian paper matching ({top1['posterior']}%)."
        )
        containment_action = (
            f"Immediate containment on {wm_cid}: digital copy-paste watermark verified. "
            f"Lock {wm_cid} session and preserve exam continuity for all other 499 centers."
        )
    elif len(watermark_detections) >= 2:
        detection_layer = "Layer 1 (Multi-Watermark) + Layer 2"
        verdict = "Mixed-Source Watermarked Leak (2+ Centers)"
        verdict_tone = "indigo"
        wm_summary = ", ".join(f"{w['center_id']} ({w['count']}x)" for w in watermark_detections[:3])
        uncertainty = f"Multi-center digital leak confirmed by invisible watermarks: {wm_summary}."
        containment_action = f"Quarantine all watermarked centers ({wm_summary}) and audit proctor device access."
    elif fabricated_count / len(line_results) >= 0.5:
        detection_layer = "Layer 2 (Fabrication Filter)"
        verdict = "Likely Fabricated / Low Evidence"
        verdict_tone = "rose"
        uncertainty = (
            f"High uncertainty — {fabricated_count} of {len(line_results)} lines appear fabricated; "
            f"remaining {len(matched)} matches are too sparse for definitive attribution."
        )
        containment_action = "Do NOT suspend any center yet — majority of leaked items are fabricated."
    elif setter_leak:
        detection_layer = "Layer 2 (Setter-Memory Attribution)"
        verdict = f"Setter-Memory Leak Suspected (Setter #{setter_leak['setter_id']})"
        verdict_tone = "amber"
        uncertainty = (
            f"No <=3-center paper combination explains these items, while {setter_leak['hits']}/{setter_leak['total_matched']} "
            f"matched questions come from Setter #{setter_leak['setter_id']} (centers are capped at <=6 per setter)."
        )
        containment_action = (
            f"Audit Setter #{setter_leak['setter_id']}'s question bank submissions; replace/quarantine their items before release."
        )
    elif mixed_centers:
        c_count = len(mixed_centers["centers"])
        c_desc = " + ".join(f"{ch['center_id']} ({ch['hits']})" for ch in mixed_centers["centers"])
        detection_layer = f"Layer 2 ({c_count}-Center Set Cover)"
        verdict = f"Mixed-Source Leak Detected ({c_count} Centers)"
        verdict_tone = "indigo"
        decoy_note = f" ({fabricated_count} decoy line(s) filtered)" if fabricated_count > 0 else ""
        uncertainty = (
            f"Moderate uncertainty — no single center covers all evidence, but {c_desc} explain "
            f"{mixed_centers['combined_coverage']}% of matched items{decoy_note}."
        )
        containment_action = (
            f"Investigate collusion across {', '.join(ch['center_id'] for ch in mixed_centers['centers'])}; "
            f"other {500 - c_count} centers remain unaffected."
        )
    elif top1["posterior"] < 55.0 or len(matched) < 3:
        detection_layer = "Layer 2 (Inconclusive / Low-Sample)"
        verdict = "Inconclusive — Collect More Evidence"
        verdict_tone = "amber"
        runner_txt = f" Runner-up: {top2['center_id']} ({top2['posterior']}%)." if top2 else ""
        uncertainty = (
            f"High uncertainty — top candidate {top1['center_id']} holds only {top1['posterior']}% posterior "
            f"across {len(matched)} match(es).{runner_txt}"
        )
        containment_action = "Do NOT suspend any center yet; collect additional leaked items to narrow candidates."
    elif top1["posterior"] < 75.0:
        detection_layer = "Layer 2 (Moderate-Confidence Bayesian)"
        verdict = "Moderate / Ambiguous Attribution"
        verdict_tone = "amber"
        runner_txt = f" Runner-up: {top2['center_id']} ({top2['posterior']}%)." if top2 else ""
        uncertainty = (
            f"Moderate uncertainty — {top1['center_id']} holds {top1['posterior']}% posterior probability.{runner_txt}"
        )
        containment_action = f"Place {top1['center_id']} on watchlist and request additional leaked samples."

    return {
        "line_results": line_results,
        "matched_count": len(matched),
        "fabricated_count": fabricated_count,
        "watermark_detections": watermark_detections,
        "detection_layer": detection_layer,
        "verdict": verdict,
        "verdict_tone": verdict_tone,
        "uncertainty": uncertainty,
        "containment_action": containment_action,
        "top_centers": top_centers,
        "mixed_pair": mixed_pair,
        "mixed_centers": mixed_centers,
        "setter_leak": setter_leak,
        "affected_centers": {
            "count": sum(1 for s in scored if s["hits"] > 0),
            "top_affected": [
                {"center_id": s["center"]["center_id"], "shared_count": s["hits"]}
                for s in sorted(scored, key=lambda x: x["hits"], reverse=True)
                if s["hits"] > 0
            ][:15],
        },
    }

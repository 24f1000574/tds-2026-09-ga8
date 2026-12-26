import gzip
import hashlib
import hmac
import io
import itertools
import json
import math
import os
import re
import sqlite3
import threading
import urllib.request
from collections import Counter
from contextlib import contextmanager
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

app = FastAPI(title="TDS GA8 Services")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = os.environ.get("DB_PATH", "ga8_state.db")

Q6_KEY = os.environ.get("Q6_ATTEST_KEY", "8541e470aae648e07c18bc276e91890aff4e8a4ebd7e47a440f473433efe626b")
Q7_KEY = os.environ.get("Q7_ATTEST_KEY", "6949f465cc0bd0ce35c05cfa8b37fa864ddc0b4a7ef54093f9de03611e07c518")
Q8_KEY = os.environ.get("Q8_ATTEST_KEY", "a4d7a5281f1f61583a626b3541fc32f163cfc3380f6313844d65e4e6adece86e")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ledger_ops (
                run_id TEXT NOT NULL,
                op_key TEXT NOT NULL,
                account TEXT NOT NULL,
                delta REAL NOT NULL,
                PRIMARY KEY (run_id, op_key)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ledger_balances (
                run_id TEXT NOT NULL,
                account TEXT NOT NULL,
                balance REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (run_id, account)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS merkle_leaves (
                run_id TEXT NOT NULL,
                idx INTEGER NOT NULL,
                leaf_hash BLOB NOT NULL,
                PRIMARY KEY (run_id, idx)
            )
            """
        )
        conn.commit()


init_db()


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=30.0, isolation_level=None)
    try:
        yield conn
    finally:
        conn.close()


def hmac_proof(key: str, nonce: str) -> str:
    return hmac.new(key.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()


@app.get("/")
def root():
    return {"status": "ok"}


# ==================== Q6: Durable Ledger ====================

class OpBody(BaseModel):
    account: str
    delta: float | int


class ApplyRequest(BaseModel):
    run_id: str
    key: str
    op: OpBody


@app.post("/q6/apply")
def q6_apply(req: ApplyRequest):
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT account FROM ledger_ops WHERE run_id = ? AND op_key = ?",
                (req.run_id, req.key),
            ).fetchone()
            if row is not None:
                orig_account = row[0]
                bal_row = conn.execute(
                    "SELECT balance FROM ledger_balances WHERE run_id = ? AND account = ?",
                    (req.run_id, orig_account),
                ).fetchone()
                bal = bal_row[0] if bal_row else 0
                if isinstance(bal, float) and bal.is_integer():
                    bal = int(bal)
                conn.execute("COMMIT")
                return {"balance": bal, "applied": False}

            conn.execute(
                "INSERT INTO ledger_ops (run_id, op_key, account, delta) VALUES (?, ?, ?, ?)",
                (req.run_id, req.key, req.op.account, req.op.delta),
            )
            conn.execute(
                """
                INSERT INTO ledger_balances (run_id, account, balance)
                VALUES (?, ?, ?)
                ON CONFLICT(run_id, account) DO UPDATE SET balance = balance + excluded.balance
                """,
                (req.run_id, req.op.account, req.op.delta),
            )
            bal_row = conn.execute(
                "SELECT balance FROM ledger_balances WHERE run_id = ? AND account = ?",
                (req.run_id, req.op.account),
            ).fetchone()
            bal = bal_row[0] if bal_row else 0
            if isinstance(bal, float) and bal.is_integer():
                bal = int(bal)
            conn.execute("COMMIT")
            return {"balance": bal, "applied": True}
        except Exception:
            conn.execute("ROLLBACK")
            raise


@app.get("/q6/state")
def q6_state(run_id: str = Query(...)):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT account, balance FROM ledger_balances WHERE run_id = ?",
            (run_id,),
        ).fetchall()
    balances: Dict[str, Any] = {}
    for acc, bal in rows:
        balances[acc] = int(bal) if isinstance(bal, float) and bal.is_integer() else bal
    return {"balances": balances}


@app.get("/q6/attest")
def q6_attest(nonce: str = Query(...)):
    return {"proof": hmac_proof(Q6_KEY, nonce)}


# ==================== Q7: Merkle Vault (RFC 6962) ====================

EMPTY_ROOT = hashlib.sha256(b"").digest()


def mth(leaves: List[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def inclusion_path(m: int, leaves: List[bytes]) -> List[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]


class ResetRequest(BaseModel):
    run_id: str


class AppendRequest(BaseModel):
    run_id: str
    data: str


@app.post("/q7/reset")
def q7_reset(req: ResetRequest):
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM merkle_leaves WHERE run_id = ?", (req.run_id,))
        conn.execute("COMMIT")
    return {"ok": True}


@app.post("/q7/append")
def q7_append(req: AppendRequest):
    leaf = hashlib.sha256(b"\x00" + req.data.encode("utf-8")).digest()
    with get_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT COALESCE(MAX(idx) + 1, 0) FROM merkle_leaves WHERE run_id = ?",
                (req.run_id,),
            ).fetchone()
            idx = row[0]
            conn.execute(
                "INSERT INTO merkle_leaves (run_id, idx, leaf_hash) VALUES (?, ?, ?)",
                (req.run_id, idx, leaf),
            )
            rows = conn.execute(
                "SELECT leaf_hash FROM merkle_leaves WHERE run_id = ? ORDER BY idx ASC",
                (req.run_id,),
            ).fetchall()
            leaves = [bytes(r[0]) for r in rows]
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    root = mth(leaves)
    return {"index": idx, "leaf_hash": leaf.hex(), "root": root.hex()}


@app.get("/q7/proof")
def q7_proof(run_id: str = Query(...), index: int = Query(...)):
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT leaf_hash FROM merkle_leaves WHERE run_id = ? ORDER BY idx ASC",
            (run_id,),
        ).fetchall()
    leaves = [bytes(r[0]) for r in rows]
    if index < 0 or index >= len(leaves):
        raise HTTPException(status_code=400, detail="index out of range")
    root = mth(leaves)
    path = inclusion_path(index, leaves)
    return {
        "leaf_hash": leaves[index].hex(),
        "root": root.hex(),
        "audit_path": [p.hex() for p in path],
    }


@app.get("/q7/attest")
def q7_attest(nonce: str = Query(...)):
    return {"proof": hmac_proof(Q7_KEY, nonce)}


# ==================== Q8: Codebreaker (Bulls & Cows) ====================

ALL_CODES = list(itertools.permutations(range(10), 4))


def score_guess(secret: tuple[int, ...], guess: tuple[int, ...]) -> tuple[int, int]:
    bulls = sum(1 for a, b in zip(secret, guess) if a == b)
    total_matches = len(set(secret) & set(guess))
    return bulls, total_matches - bulls


FIRST_GUESS = (0, 1, 2, 3)


class HistoryItem(BaseModel):
    guess: List[int]
    bulls: int
    cows: int


class GuessRequest(BaseModel):
    game_id: str | None = None
    spec: Dict[str, Any] | None = None
    history: List[HistoryItem] = []


def choose_best_guess(candidates: List[tuple[int, ...]]) -> tuple[int, ...]:
    if len(candidates) <= 2:
        return candidates[0]

    cand_set = set(candidates)
    pool = ALL_CODES if len(candidates) <= 400 else candidates

    best_guess = candidates[0]
    best_key = (len(candidates) + 1, 1)

    for g in pool:
        buckets = Counter(score_guess(c, g) for c in candidates)
        worst = max(buckets.values())
        key = (worst, 0 if g in cand_set else 1)
        if key < best_key:
            best_key = key
            best_guess = g
            if worst == 1 and g in cand_set:
                break
    return best_guess


TURN2_CACHE: Dict[tuple[int, int], tuple[int, ...]] = {
    (0, 0): (4, 5, 6, 7),
    (0, 1): (1, 7, 4, 5),
    (0, 2): (1, 4, 3, 7),
    (0, 3): (1, 4, 3, 7),
    (0, 4): (0, 2, 3, 1),
    (1, 0): (0, 1, 4, 7),
    (1, 1): (0, 1, 4, 7),
    (1, 2): (0, 1, 4, 7),
    (1, 3): (0, 2, 3, 1),
    (2, 0): (0, 4, 5, 7),
    (2, 1): (0, 2, 4, 7),
    (2, 2): (0, 1, 2, 4),
    (3, 0): (0, 1, 4, 5),
    (4, 0): (0, 1, 2, 3),
}


@app.post("/q8/guess")
def q8_guess(req: GuessRequest):
    if not req.history:
        return {"guess": list(FIRST_GUESS)}

    if len(req.history) == 1 and tuple(req.history[0].guess) == FIRST_GUESS:
        key = (req.history[0].bulls, req.history[0].cows)
        if key in TURN2_CACHE:
            return {"guess": list(TURN2_CACHE[key])}

    candidates = ALL_CODES
    for h in req.history:
        g = tuple(h.guess)
        bc = (h.bulls, h.cows)
        candidates = [c for c in candidates if score_guess(c, g) == bc]

    if not candidates:
        raise HTTPException(status_code=400, detail="Inconsistent history")

    guess = choose_best_guess(candidates)
    return {"guess": list(guess)}


@app.get("/q8/attest")
def q8_attest(nonce: str = Query(...)):
    return {"proof": hmac_proof(Q8_KEY, nonce)}


# ==================== Q9: Skill Quest (TDS Video Search) ====================

Q9_DB_PATH = os.environ.get("Q9_DB_PATH", "q9_fts.db")
Q9_CHUNKS_GZ = os.environ.get("Q9_CHUNKS_GZ", "q9_chunks.jsonl.gz")
_q9_lock = threading.Lock()
_q9_ready = False


def ensure_q9_index() -> None:
    global _q9_ready
    if _q9_ready:
        return
    with _q9_lock:
        if _q9_ready:
            return
        if not os.path.exists(Q9_DB_PATH):
            gz_stream = None
            if os.path.exists(Q9_CHUNKS_GZ):
                gz_stream = gzip.open(Q9_CHUNKS_GZ, "rt", encoding="utf-8")
            else:
                req = urllib.request.Request(
                    "https://files.catbox.moe/imr4fs.gz",
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    gz_bytes = resp.read()
                gz_stream = gzip.open(io.BytesIO(gz_bytes), "rt", encoding="utf-8")
            if gz_stream is not None:
                conn = sqlite3.connect(Q9_DB_PATH)
                conn.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS chunks USING fts5(vid UNINDEXED, start_t UNINDEXED, title, text, tokenize='porter unicode61')"
                )
                batch = []
                with gz_stream as f:
                    for line in f:
                        batch.append(tuple(json.loads(line)))
                        if len(batch) >= 5000:
                            conn.executemany(
                                "INSERT INTO chunks (vid, start_t, title, text) VALUES (?, ?, ?, ?)",
                                batch,
                            )
                            batch.clear()
                    if batch:
                        conn.executemany(
                            "INSERT INTO chunks (vid, start_t, title, text) VALUES (?, ?, ?, ?)",
                            batch,
                        )
                conn.commit()
                conn.close()
        _q9_ready = True


SKILL_MD = """# TDS Video Timestamp Finder

Find the exact YouTube video and timestamp in the TDS course lectures that answers the student's question.

## Instructions
1. Pick 3 to 6 specific keywords from the question (for example: `deploy google cloud app` or `duckdb parquet`).
2. Run this curl command in bash:
   ```bash
   curl -sG "https://tds-ga8-services-7y4y.onrender.com/q9/search" --data-urlencode "q=YOUR KEYWORDS"
   ```
3. If no results are returned, run one more search with 2 to 3 broader keywords.
4. Output ONLY valid JSON (no markdown code fences, no explanation) with the exact question and up to 5 best matching `url` strings from the results:
   {"question": "EXACT_QUESTION_HERE", "links": ["https://www.youtube.com/watch?v=...&t=...s"]}
"""


@app.get("/q9/skill.md", response_class=PlainTextResponse)
def q9_skill():
    return SKILL_MD


@app.get("/q9/search")
def q9_search(q: str = Query(..., min_length=1), limit: int = Query(5, ge=1, le=10)):
    ensure_q9_index()
    if not os.path.exists(Q9_DB_PATH):
        return {"results": []}
    tokens = re.findall(r"[A-Za-z0-9]+", q)
    if not tokens:
        return {"results": []}

    conn = sqlite3.connect(Q9_DB_PATH)
    seen = set()
    results = []

    def run_fts(expr: str) -> None:
        rows = conn.execute(
            "SELECT vid, start_t, title, substr(text, 1, 220) FROM chunks WHERE chunks MATCH ? ORDER BY bm25(chunks, 2.0, 1.0) LIMIT 40",
            (expr,),
        ).fetchall()
        for vid, st, title, snip in rows:
            if vid in seen:
                continue
            seen.add(vid)
            results.append({
                "url": f"https://www.youtube.com/watch?v={vid}&t={st}s",
                "title": title,
                "snippet": snip,
            })
            if len(results) >= limit:
                break

    if 1 < len(tokens) <= 4:
        run_fts(" AND ".join(tokens))
    if len(results) < limit:
        run_fts(" OR ".join(tokens))

    conn.close()
    return {"results": results}

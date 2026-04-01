# Tamper-Evident Logging System

Industry-grade cryptographic audit log. Any modification, deletion, reorder, or forgery of entries is detected on next verification.

## Quick start

```bash
pip install fastapi uvicorn
python api/server.py      # REST API on :8000
python tests/test_engine.py  # 20 tests — all pass
```

## Project structure

```
tamper_evident_log/
├── core/
│   └── engine.py       # Cryptographic chain engine + Merkle tree
├── api/
│   └── server.py       # FastAPI REST interface
├── tests/
│   └── test_engine.py  # 20 tamper-detection tests
├── DOCUMENTATION.md    # Full technical documentation
└── README.md
```

## Security mechanisms

| Mechanism | Purpose |
|---|---|
| SHA-256 chaining | Links every entry to its predecessor |
| HMAC-SHA256 | Authenticates entries; forgery impossible without key |
| Sequence IDs | Detects deletion and reorder in O(1) |
| Merkle tree | O(log n) membership proofs; single root commits all entries |
| WAL + fsync | Crash-safe append-only writes |

## What is detected

- Field modification (any field in any entry)
- HMAC forgery (requires secret key — impossible without it)
- Entry deletion (sequence gap + chain break)  
- Entry reorder (sequence mismatch + prev_hash violation)
- Forged entry injection (HMAC invalid, sequence wrong)

See `DOCUMENTATION.md` for full threat model, cryptographic specification, and API reference.

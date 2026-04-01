"""
Tamper-Evident Log — REST API
==============================
Endpoints
---------
POST   /logs                  Add a new log entry
GET    /logs                  List entries (paginated, filterable)
GET    /logs/{entry_id}       Get a single entry by UUID
GET    /logs/verify             Full chain verification
GET    /logs/proof/{sequence_id} Merkle proof for one entry
GET    /stats                 Aggregated statistics
DELETE /logs/{entry_id}       (Intentionally marks attempt in meta — cannot truly delete)
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
import time

from core.engine import TamperEvidentLog, EventType

# ── App Setup ────────────────────────────────────────────────────────────────

app = FastAPI(
    title       ="Tamper-Evident Log API",
    description ="Cryptographically chained audit logging system",
    version     ="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins     =["*"],
    allow_credentials =True,
    allow_methods     =["*"],
    allow_headers     =["*"],
)

LOG = TamperEvidentLog(storage_path="/tmp/audit.log.ndjson")

# ── Schemas ──────────────────────────────────────────────────────────────────

class AddEntryRequest(BaseModel):
    event_type  : str         = Field(..., examples=["LOGIN_SUCCESS"])
    actor       : str         = Field(..., examples=["alice@corp.com"])
    description : str         = Field(..., examples=["User logged in from 10.0.0.1"])
    metadata    : Dict[str, Any] = Field(default_factory=dict)

class EntryOut(BaseModel):
    sequence_id  : int
    entry_id     : str
    timestamp_ns : int
    timestamp_iso: str
    event_type   : str
    actor        : str
    description  : str
    metadata     : Dict[str, Any]
    prev_hash    : str
    entry_hash   : str
    hmac_tag     : str

def entry_to_out(e) -> EntryOut:
    import datetime
    ts = datetime.datetime.utcfromtimestamp(e.timestamp_ns / 1e9).isoformat() + "Z"
    return EntryOut(
        sequence_id  =e.sequence_id,
        entry_id     =e.entry_id,
        timestamp_ns =e.timestamp_ns,
        timestamp_iso=ts,
        event_type   =e.event_type,
        actor        =e.actor,
        description  =e.description,
        metadata     =e.metadata,
        prev_hash    =e.prev_hash,
        entry_hash   =e.entry_hash,
        hmac_tag     =e.hmac_tag,
    )

# ── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.post("/logs", response_model=EntryOut, status_code=201)
def add_log(req: AddEntryRequest):
    try:
        entry = LOG.add_entry(
            event_type  =req.event_type,
            actor       =req.actor,
            description =req.description,
            metadata    =req.metadata,
        )
        return entry_to_out(entry)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/logs", response_model=List[EntryOut])
def list_logs(
    limit     : int           = Query(50, ge=1, le=500),
    offset    : int           = Query(0,  ge=0),
    event_type: Optional[str] = Query(None),
    actor     : Optional[str] = Query(None),
):
    entries = LOG.get_entries(limit=limit, offset=offset,
                              event_type=event_type, actor=actor)
    return [entry_to_out(e) for e in entries]


@app.get("/logs/verify")
def verify_all(
    start: int = Query(0, ge=0),
    end  : Optional[int] = Query(None),
):
    result = LOG.verify(start=start, end=end)
    return {
        "valid"           : result.valid,
        "total_entries"   : result.total_entries,
        "checked_entries" : result.checked_entries,
        "first_bad_index" : result.first_bad_index,
        "errors"          : result.errors,
        "merkle_root"     : result.merkle_root,
        "chain_intact"    : result.chain_intact,
        "hmac_intact"     : result.hmac_intact,
        "sequence_intact" : result.sequence_intact,
    }


@app.get("/logs/proof/{sequence_id}")
def merkle_proof(sequence_id: int):
    try:
        return LOG.merkle_proof(sequence_id)
    except IndexError:
        raise HTTPException(status_code=404, detail="Entry not found")


@app.get("/logs/{entry_id}", response_model=EntryOut)
def get_log(entry_id: str):
    entry = LOG.get_entry(entry_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")
    return entry_to_out(entry)


@app.get("/stats")
def get_stats():
    return LOG.stats()


@app.delete("/logs/{entry_id}")
def attempt_delete(entry_id: str):
    """
    Deletion is not permitted.
    The ATTEMPT itself is logged as a SECURITY_ALERT.
    """
    LOG.add_entry(
        event_type  =EventType.SECURITY_ALERT,
        actor       ="API_GATEWAY",
        description =f"Deletion attempt on entry {entry_id} — DENIED",
        metadata    ={"attempted_entry_id": entry_id},
    )
    raise HTTPException(
        status_code=403,
        detail="Log entries are immutable. Deletion attempt has been logged.",
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

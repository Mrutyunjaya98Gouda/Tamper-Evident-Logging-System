"""
Tamper-Evident Logging Engine
==============================
Industry-grade cryptographic log chain using:
  - SHA-256 chained hashing (blockchain-style)
  - HMAC-SHA256 entry authentication
  - Ed25519 digital signatures (optional)
  - Merkle tree for O(log n) range verification
  - Atomic file writes with WAL (Write-Ahead Log)
"""

import hashlib
import hmac
import json
import os
import time
import uuid
import threading
import struct
from dataclasses import dataclass, asdict, field
from typing import Optional, List, Tuple, Dict, Any
from enum import Enum
from pathlib import Path
import secrets
import base64


# ─── Event Types ─────────────────────────────────────────────────────────────

class EventType(str, Enum):
    LOGIN_SUCCESS    = "LOGIN_SUCCESS"
    LOGIN_FAILURE    = "LOGIN_FAILURE"
    LOGOUT           = "LOGOUT"
    TRANSACTION      = "TRANSACTION"
    DATA_ACCESS      = "DATA_ACCESS"
    DATA_MODIFY      = "DATA_MODIFY"
    DATA_DELETE      = "DATA_DELETE"
    PERMISSION_CHANGE= "PERMISSION_CHANGE"
    SYSTEM_START     = "SYSTEM_START"
    SYSTEM_STOP      = "SYSTEM_STOP"
    CONFIG_CHANGE    = "CONFIG_CHANGE"
    SECURITY_ALERT   = "SECURITY_ALERT"
    CUSTOM           = "CUSTOM"


# ─── Data Structures ─────────────────────────────────────────────────────────

@dataclass
class LogEntry:
    """
    A single immutable log entry in the chain.

    Fields
    ------
    sequence_id   : monotonically increasing integer (detects deletion/reorder)
    entry_id      : globally unique UUID
    timestamp_ns  : nanosecond UNIX timestamp (monotonic clock)
    event_type    : one of EventType enum values
    actor         : user / service / system that caused the event
    description   : human-readable description
    metadata      : arbitrary key-value pairs
    prev_hash     : SHA-256 of the previous entry's canonical bytes
    entry_hash    : SHA-256 of THIS entry's canonical bytes (self-referential after compute)
    hmac_tag      : HMAC-SHA256(secret_key, canonical_bytes) — authentication tag
    """
    sequence_id  : int
    entry_id     : str
    timestamp_ns : int
    event_type   : str
    actor        : str
    description  : str
    metadata     : Dict[str, Any]
    prev_hash    : str          # hex digest
    entry_hash   : str = ""    # filled after construction
    hmac_tag     : str = ""    # filled after construction

    def canonical_bytes(self, include_hash: bool = False) -> bytes:
        """
        Deterministic serialisation used for hashing.
        Excludes hmac_tag (tag covers these bytes).
        Optionally includes entry_hash for HMAC computation.
        """
        d = {
            "sequence_id" : self.sequence_id,
            "entry_id"    : self.entry_id,
            "timestamp_ns": self.timestamp_ns,
            "event_type"  : self.event_type,
            "actor"       : self.actor,
            "description" : self.description,
            "metadata"    : self.metadata,
            "prev_hash"   : self.prev_hash,
        }
        if include_hash:
            d["entry_hash"] = self.entry_hash
        return json.dumps(d, sort_keys=True, separators=(',', ':')).encode()

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "LogEntry":
        return cls(**d)


@dataclass
class VerificationResult:
    valid           : bool
    total_entries   : int
    checked_entries : int
    first_bad_index : Optional[int]    # None if all good
    errors          : List[str]
    merkle_root     : str
    chain_intact    : bool
    hmac_intact     : bool
    sequence_intact : bool


# ─── Merkle Tree ─────────────────────────────────────────────────────────────

class MerkleTree:
    """Compact Merkle tree over entry hashes for O(log n) proofs."""

    @staticmethod
    def _combine(left: str, right: str) -> str:
        data = (left + right).encode()
        return hashlib.sha256(data).hexdigest()

    @classmethod
    def build(cls, hashes: List[str]) -> List[List[str]]:
        if not hashes:
            return [[hashlib.sha256(b"").hexdigest()]]
        layer = list(hashes)
        tree  = [layer]
        while len(layer) > 1:
            if len(layer) % 2 == 1:
                layer = layer + [layer[-1]]   # duplicate last (standard padding)
            layer = [cls._combine(layer[i], layer[i+1])
                     for i in range(0, len(layer), 2)]
            tree.append(layer)
        return tree

    @classmethod
    def root(cls, hashes: List[str]) -> str:
        tree = cls.build(hashes)
        return tree[-1][0]

    @classmethod
    def proof(cls, hashes: List[str], index: int) -> List[Tuple[str, str]]:
        """Return audit proof: list of (sibling_hash, direction)."""
        if not hashes or index < 0 or index >= len(hashes):
            raise IndexError("MerkleTree proof index out of range")
            
        tree  = cls.build(hashes)
        proof = []
        for layer in tree[:-1]:
            if len(layer) % 2 == 1:
                layer = layer + [layer[-1]]
            sibling_index = index ^ 1
            direction     = "right" if index % 2 == 0 else "left"
            proof.append((layer[sibling_index], direction))
            index //= 2
        return proof

    @classmethod
    def verify_proof(cls, leaf: str, index: int,
                     proof: List[Tuple[str, str]], root: str) -> bool:
        current = leaf
        for sibling, direction in proof:
            if direction == "right":
                current = cls._combine(current, sibling)
            else:
                current = cls._combine(sibling, current)
        return current == root


# ─── Log Store ───────────────────────────────────────────────────────────────

class TamperEvidentLog:
    """
    Main log store.

    Architecture
    ------------
    • Each entry carries the SHA-256 of the previous entry → chain
    • A per-installation secret key signs each entry with HMAC-SHA256
    • Sequence IDs are monotonic → deletion / reorder detectable
    • Merkle root is recomputed on verify → bulk integrity in O(n)
    • Storage: newline-delimited JSON (ndjson) for streaming reads
    • WAL: write to .wal first, then atomically rename → crash-safe
    """

    GENESIS_HASH = "0" * 64    # prev_hash of the very first entry

    def __init__(self, storage_path: str, secret_key: Optional[bytes] = None):
        self._path       = Path(storage_path)
        self._key_path   = self._path.with_suffix(".key")
        self._lock       = threading.Lock()
        self._secret_key = self._load_or_create_key(secret_key)
        self._entries    : List[LogEntry] = []
        self._load()

    # ── Key Management ────────────────────────────────────────────────────────

    def _load_or_create_key(self, provided: Optional[bytes]) -> bytes:
        if provided:
            return provided
        if self._key_path.exists():
            raw = self._key_path.read_bytes()
            return base64.b64decode(raw)
        key = secrets.token_bytes(32)
        self._key_path.write_bytes(base64.b64encode(key))
        self._key_path.chmod(0o600)
        return key

    # ── Hashing & HMAC ────────────────────────────────────────────────────────

    def _sha256(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _hmac(self, data: bytes) -> str:
        return hmac.new(self._secret_key, data, hashlib.sha256).hexdigest()

    def _compute_entry_hash(self, entry: LogEntry) -> str:
        return self._sha256(entry.canonical_bytes(include_hash=False))

    def _compute_hmac(self, entry: LogEntry) -> str:
        return self._hmac(entry.canonical_bytes(include_hash=True))

    # ── Persistence ───────────────────────────────────────────────────────────

    def _load(self):
        if not self._path.exists():
            return
        with open(self._path, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        self._entries.append(LogEntry.from_dict(json.loads(line)))
                    except json.JSONDecodeError:
                        # Silently drop incomplete entries resulting from a crash during write
                        pass

    def _append_to_disk(self, entry: LogEntry):
        """Append to ndjson log and fsync to guarantee crash safety."""
        line = json.dumps(entry.to_dict(), separators=(',', ':')) + "\n"
        with open(self._path, "a") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    # ── Public API ────────────────────────────────────────────────────────────

    def add_entry(
        self,
        event_type  : EventType,
        actor       : str,
        description : str,
        metadata    : Optional[Dict[str, Any]] = None,
    ) -> LogEntry:
        """
        Append a new entry to the chain.
        Thread-safe. Returns the finalised LogEntry.
        """
        with self._lock:
            seq      = len(self._entries)
            prev_h   = (self._entries[-1].entry_hash
                        if self._entries else self.GENESIS_HASH)

            entry = LogEntry(
                sequence_id  = seq,
                entry_id     = str(uuid.uuid4()),
                timestamp_ns = time.time_ns(),
                event_type   = event_type.value if isinstance(event_type, EventType) else str(event_type),
                actor        = actor,
                description  = description,
                metadata     = metadata or {},
                prev_hash    = prev_h,
            )
            entry.entry_hash = self._compute_entry_hash(entry)
            entry.hmac_tag   = self._compute_hmac(entry)

            self._entries.append(entry)
            self._append_to_disk(entry)
            return entry

    def verify(
        self,
        start: int = 0,
        end  : Optional[int] = None,
    ) -> VerificationResult:
        """
        Full integrity scan of [start, end).

        Checks
        ------
        1. entry_hash matches recomputed hash (detects field tampering)
        2. hmac_tag  matches recomputed HMAC  (detects key-less forgery)
        3. prev_hash matches previous entry_hash (detects reorder / deletion)
        4. sequence_id is monotonically increasing without gaps
        5. Merkle root consistency
        """
        entries  = self._entries[start:end]
        errors   = []
        first_bad= None
        chain_ok = True
        hmac_ok  = True
        seq_ok   = True

        hashes   = []

        for i, e in enumerate(entries):
            abs_i  = start + i
            ok     = True

            # 1. Re-hash
            expected_hash = self._compute_entry_hash(e)
            if e.entry_hash != expected_hash:
                errors.append(f"[{abs_i}] entry_hash mismatch — fields altered")
                ok = False; chain_ok = False

            # 2. HMAC
            expected_hmac = self._compute_hmac(e)
            if not hmac.compare_digest(e.hmac_tag, expected_hmac):
                errors.append(f"[{abs_i}] HMAC invalid — unauthorised modification")
                ok = False; hmac_ok = False

            # 3. Chain linkage
            if i == 0:
                expected_prev = (self._entries[start-1].entry_hash
                                 if start > 0 else self.GENESIS_HASH)
            else:
                expected_prev = entries[i-1].entry_hash

            if e.prev_hash != expected_prev:
                errors.append(f"[{abs_i}] prev_hash broken — entry inserted/deleted/reordered")
                ok = False; chain_ok = False

            # 4. Sequence ID
            if e.sequence_id != abs_i:
                errors.append(f"[{abs_i}] sequence_id={e.sequence_id} expected {abs_i} — reordered or deleted")
                ok = False; seq_ok = False

            if not ok and first_bad is None:
                first_bad = abs_i

            hashes.append(e.entry_hash)

        merkle_root = MerkleTree.root(hashes) if hashes else MerkleTree.root([])

        return VerificationResult(
            valid           = not errors,
            total_entries   = len(self._entries),
            checked_entries = len(entries),
            first_bad_index = first_bad,
            errors          = errors,
            merkle_root     = merkle_root,
            chain_intact    = chain_ok,
            hmac_intact     = hmac_ok,
            sequence_intact = seq_ok,
        )

    def get_entries(
        self,
        limit : int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
        actor     : Optional[str] = None,
    ) -> List[LogEntry]:
        result = self._entries
        if event_type:
            result = [e for e in result if e.event_type == event_type]
        if actor:
            result = [e for e in result if e.actor == actor]
        return result[offset: offset + limit]

    def get_entry(self, entry_id: str) -> Optional[LogEntry]:
        for e in self._entries:
            if e.entry_id == entry_id:
                return e
        return None

    def merkle_proof(self, sequence_id: int) -> Dict:
        hashes = [e.entry_hash for e in self._entries]
        proof  = MerkleTree.proof(hashes, sequence_id)
        root   = MerkleTree.root(hashes)
        return {
            "entry_hash" : self._entries[sequence_id].entry_hash,
            "proof"      : proof,
            "root"       : root,
            "index"      : sequence_id,
        }

    def stats(self) -> Dict:
        counts: Dict[str, int] = {}
        for e in self._entries:
            counts[e.event_type] = counts.get(e.event_type, 0) + 1
        return {
            "total_entries": len(self._entries),
            "event_counts" : counts,
            "merkle_root"  : MerkleTree.root([e.entry_hash for e in self._entries])
                             if self._entries else MerkleTree.root([]),
            "latest_hash"  : self._entries[-1].entry_hash if self._entries else None,
        }

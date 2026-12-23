"""The two signed records: log entries and the head that commits to all of them.

Two reserved kinds of entries connect the segments of a log. The last entry of a
finished segment is a :class:`Closing`, the first entry of the next one an
:class:`Opening`.
"""

import hashlib
import hmac
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

FORMAT_VERSION = 2
MAX_DEPTH = 64  # levels of nesting in the metadata, which itself is level 1

_HEX = re.compile(r"[0-9a-f]*")
_HEX_LENGTHS = {
    "log_id": 32, "root": 64, "last_hash": 64, "prev_hash": 64, "entry_hash": 64, "mac": 64,
}  # fmt: skip


class FormatError(ValueError):
    """The bytes are not a record of this format."""


def canonical(value: Any) -> bytes:
    """One byte string per value: sorted keys, no spaces, ASCII only, no NaN."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def check_content(*values: Any) -> None:
    """Refuse what some readers could not read back: deep nesting and broken Unicode."""
    waiting = [(value, 0) for value in values]
    while waiting:
        value, depth = waiting.pop()
        if isinstance(value, str):
            if not value.isascii():
                try:
                    value.encode()
                except UnicodeEncodeError as e:
                    raise FormatError("text is not valid Unicode") from e
        elif isinstance(value, dict | list):
            if depth == MAX_DEPTH:
                raise FormatError(f"nested more than {MAX_DEPTH} levels deep")
            children = [*value, *value.values()] if isinstance(value, dict) else value
            waiting.extend((child, depth + 1) for child in children)


def _mac(key: bytes, purpose: bytes, data: bytes) -> str:
    # The purpose keeps a tag for one kind of record from being valid for another.
    return hmac.new(key, purpose + b"\x00" + data, hashlib.sha256).hexdigest()


def mac_key_id(key: bytes) -> str:
    """Names a MAC key without revealing it."""
    return _mac(key, b"tamperlog-key-id", b"")


def genesis_hash(log_id: str) -> str:
    """The previous hash of the first entry. It ties every entry to one log."""
    return hashlib.sha256(b"tamperlog-genesis\x00" + log_id.encode()).hexdigest()


def _parse(data: bytes, fields: dict[str, type]) -> dict[str, Any]:
    try:
        value = json.loads(data)
        # Refuses duplicate keys and other spellings that hide content from the hash.
        is_canonical = canonical(value) == data
    except (ValueError, RecursionError) as e:
        raise FormatError("not valid JSON") from e
    if not isinstance(value, dict) or set(value) != set(fields):
        raise FormatError("wrong fields")
    for name, kind in fields.items():
        if type(value[name]) is not kind:
            raise FormatError(f"wrong type for {name}")
    if value["v"] != FORMAT_VERSION:
        raise FormatError(f"unsupported version {value['v']}")
    if not is_canonical:
        raise FormatError("not in canonical form")
    for name in ("seq", "size", "time_ns"):
        if not 0 <= value.get(name, 0) < 2**63:
            raise FormatError(f"{name} is out of range")
    check_content(*value.values())
    for name, length in _HEX_LENGTHS.items():
        if name in value and not (len(value[name]) == length and _HEX.fullmatch(value[name])):
            raise FormatError(f"{name} is not a hash")
    if not _HEX.fullmatch(value.get("signature", "")):
        raise FormatError("signature is not hexadecimal")
    return value


@dataclass(frozen=True)
class Entry:
    seq: int
    id: str
    time_ns: int
    event_type: str
    actor: str
    description: str
    metadata: dict[str, Any]
    prev_hash: str
    entry_hash: str = ""
    mac: str = ""
    v: int = FORMAT_VERSION

    def content(self) -> bytes:
        """The bytes that the hash covers: every field except the hash and the tag."""
        fields = self.to_dict()
        del fields["entry_hash"], fields["mac"]
        return canonical(fields)

    def compute_hash(self) -> str:
        return hashlib.sha256(self.content()).hexdigest()

    def compute_mac(self, key: bytes) -> str:
        return _mac(key, b"tamperlog-entry", self.content())

    def to_dict(self) -> dict[str, Any]:
        return dict(vars(self))

    def to_line(self) -> bytes:
        return canonical(self.to_dict()) + b"\n"

    @classmethod
    def from_line(cls, line: bytes) -> "Entry":
        return cls(**_parse(line.rstrip(b"\n"), _ENTRY_FIELDS))


_ENTRY_FIELDS = {
    "seq": int, "id": str, "time_ns": int, "event_type": str, "actor": str, "description": str,
    "metadata": dict, "prev_hash": str, "entry_hash": str, "mac": str, "v": int,
}  # fmt: skip


@dataclass(frozen=True)
class Head:
    """A signed statement: "this log has ``size`` entries and this Merkle root"."""

    log_id: str
    size: int
    root: str
    last_hash: str
    time_ns: int
    mac: str = ""
    signature: str = ""  # Ed25519, hex. Empty when the log has no signing key.
    v: int = FORMAT_VERSION

    def content(self) -> bytes:
        fields = self.to_dict()
        del fields["mac"], fields["signature"]
        return canonical(fields)

    def signed_bytes(self) -> bytes:
        """What the Ed25519 signature covers."""
        return b"tamperlog-head\x00" + self.content()

    def compute_mac(self, key: bytes) -> str:
        return _mac(key, b"tamperlog-head", self.content())

    def to_dict(self) -> dict[str, Any]:
        return dict(vars(self))

    def to_bytes(self) -> bytes:
        return canonical(self.to_dict()) + b"\n"

    @classmethod
    def from_bytes(cls, data: bytes) -> "Head":
        return cls(**_parse(data.rstrip(b"\n"), _HEAD_FIELDS))


_HEAD_FIELDS = {
    "log_id": str, "size": int, "root": str, "last_hash": str, "time_ns": int,
    "mac": str, "signature": str, "v": int,
}  # fmt: skip


def read_heads(data: bytes) -> Iterator[Head]:
    """Heads from a file of a witness, or from the output of ``tamperlog head``."""
    for number, line in enumerate(data.splitlines(), 1):
        try:
            record = json.loads(line)
            if isinstance(record, dict) and set(record) == {"head", "received_ns"}:
                line = canonical(record["head"])
            yield Head.from_bytes(line)
        except (ValueError, RecursionError) as e:
            raise FormatError(f"line {number} is not a head: {e}") from e


RESERVED_PREFIX = "tamperlog."
CLOSE_EVENT = "tamperlog.close"
OPEN_EVENT = "tamperlog.open"


def _check_link(value: Any, fields: dict[str, Any]) -> dict[str, Any]:
    """``fields`` maps a name to ``int``, or to the allowed lengths of hexadecimal text."""
    if not isinstance(value, dict) or set(value) != set(fields):
        raise FormatError("a link between segments has the wrong fields")
    for name, kind in fields.items():
        item = value[name]
        if kind is int:
            good = type(item) is int and 0 <= item < 2**63
        else:
            good = isinstance(item, str) and len(item) in kind and _HEX.fullmatch(item)
        if not good:
            raise FormatError(f"wrong {name} in a link between segments")
    return value


@dataclass(frozen=True)
class Link:
    """What a segment says about the finished segment before it."""

    log_id: str
    size: int
    root: str
    last_hash: str
    mac_key: str  # see mac_key_id
    public_key: str  # Ed25519, 32 bytes in hex. Empty when the segment is not signed.


@dataclass(frozen=True)
class Opening:
    """The first entry of every segment except the first segment."""

    segment: int
    previous: Link

    def metadata(self) -> dict[str, Any]:
        return {"segment": self.segment, "previous": dict(vars(self.previous))}


@dataclass(frozen=True)
class Closing:
    """The last entry of a finished segment. Without it, missing segments would go unnoticed."""

    next_log_id: str
    next_mac_key: str
    next_public_key: str

    def metadata(self) -> dict[str, Any]:
        return dict(vars(self))


_LINK_FIELDS = {
    "log_id": (32,), "size": int, "root": (64,), "last_hash": (64,),
    "mac_key": (64,), "public_key": (0, 64),
}  # fmt: skip
_CLOSING_FIELDS = {"next_log_id": (32,), "next_mac_key": (64,), "next_public_key": (0, 64)}


def read_link(entry: Entry, closing: Closing | None) -> Opening | Closing | None:
    """The link in a reserved entry, or None for an ordinary entry.

    ``closing`` is the closing entry that came earlier in the same segment, if any.
    """
    if closing is not None:
        raise FormatError("it comes after the end of its segment")
    if not entry.event_type.startswith(RESERVED_PREFIX):
        return None
    if entry.event_type == CLOSE_EVENT:
        return Closing(**_check_link(entry.metadata, _CLOSING_FIELDS))
    if entry.event_type != OPEN_EVENT or entry.seq != 0:
        raise FormatError("its event type is reserved")
    if set(entry.metadata) != {"segment", "previous"}:
        raise FormatError("a link between segments has the wrong fields")
    segment = _check_link({"segment": entry.metadata["segment"]}, {"segment": int})["segment"]
    return Opening(segment, Link(**_check_link(entry.metadata["previous"], _LINK_FIELDS)))

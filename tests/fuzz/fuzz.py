"""Coverage-guided fuzzing of everything that reads bytes from somebody else.

    pip install atheris
    python tests/fuzz/fuzz.py records -max_total_time=60
    python tests/fuzz/fuzz.py files -max_total_time=60
    python tests/fuzz/fuzz.py witness -max_total_time=60

``records`` parses lines. ``files`` gives an attacker without keys the files of a log with
three segments. ``witness`` sends heads and proofs. A crash is an input that breaks a rule
below, or an exception that a caller does not expect.
"""

import json
import os
import random
import shutil
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

import atheris

with atheris.instrument_imports(include=["tamperlog"]):
    from tamperlog import IntegrityError, KeyChangedError, TamperEvidentLog, verify_log
    from tamperlog import records as r
    from tamperlog.files import head_path, segment_path
    from tamperlog.witness import Conflict, _check_growth

KEYS = [bytes([n]) * 32 for n in (1, 2)]
SEEDS = Path(__file__).parents[2] / "docs" / "vectors"


def fuzz_records(data: bytes) -> None:
    for parse, write in (
        (r.Entry.from_line, r.Entry.to_line),
        (r.Head.from_bytes, r.Head.to_bytes),
    ):
        try:
            record = parse(data)
        except r.FormatError:
            continue
        # Exactly one spelling: what was accepted is what would be written.
        assert write(record).rstrip(b"\n") == data.rstrip(b"\n")
        assert json.loads(data) == record.to_dict()
        if isinstance(record, r.Entry):
            try:
                link = r.read_link(record, None)
            except r.FormatError:
                continue
            assert link is None or link.metadata() == record.metadata
    try:
        list(r.read_heads(data))
    except r.FormatError:
        pass


class Files:
    """Changes to a genuine log. If a changed log is accepted, it must say the same."""

    def __init__(self) -> None:
        base = "/dev/shm" if os.path.isdir("/dev/shm") else None  # noqa: S108
        self.folder = Path(tempfile.mkdtemp(dir=base))
        self.path = self.folder / "a.log"
        self.names = [
            name for n in (1, 2, 3) for name in (segment_path(self.path, n),
                                                 head_path(segment_path(self.path, n)))
        ]  # fmt: skip
        log = TamperEvidentLog.create(self.path, KEYS[0])
        self.earlier: list[dict] = []
        for number, key in ((1, KEYS[1]), (2, None), (3, None)):
            for i in range(3):
                self.earlier.append(self.read())
                log.append("E", f"{number}-{i}", "é", {"n": [i, None, 1.5]})
            self.earlier.append(self.read())
            if number < 3:
                log.rotate(key)
        self.genuine, self.anchor = self.read(), log.head
        self.entries = [[e.content() for e in log.entries(segment=n)] for n in (1, 2, 3)]

    def read(self) -> dict:
        return {name: name.read_bytes() if name.exists() else None for name in self.names}

    def __call__(self, data: bytes) -> None:
        provider = atheris.FuzzedDataProvider(data)
        state = dict(self.genuine)
        for _ in range(provider.ConsumeIntInRange(1, 4)):
            name = self.names[provider.ConsumeIntInRange(0, 5)]
            self.change(provider, state, name)
        for name in self.names:
            if state.get(name) is None:
                name.unlink(missing_ok=True)
            else:
                name.write_bytes(state[name])

        valid = [
            verify_log(self.path, key=KEYS[1], old_keys=[KEYS[0]]).valid,
            verify_log(self.path, key=KEYS[1]).valid,
        ]
        anchored = verify_log(self.path, key=KEYS[1], anchors=[self.anchor]).valid
        verify_log(self.path)
        try:
            log = TamperEvidentLog.open(self.path, KEYS[1])
            # Without the tags: with a new key, a reader cannot check those of old segments.
            seen = [e.content() for e in log.entries()]
        except (IntegrityError, KeyChangedError, FileNotFoundError) as e:
            # After an interrupted change of keys, only the old key can finish it.
            unfinished = "once with the old keys" in str(e)
            assert unfinished or not any(valid), "valid, but it cannot be opened"
        else:
            # Somebody can move the oldest segments away. Reading then starts later, and only
            # a verification reports it. Files that were copied earlier can show an earlier
            # state, and only an anchor reports that.
            oldest = next(n for n, name in enumerate(self.names) if state[name] is not None) // 2
            genuine = [e for s in self.entries[oldest:] for e in s]
            assert seen == genuine[: len(seen)], "other entries"
            assert not any(valid) or oldest == 0, "valid without the first segment"
            assert all(valid) or state != self.genuine, "genuine, but not valid"
            assert not anchored or seen == genuine, "valid with an anchor, but entries are gone"
        assert valid[1] or not anchored, "an anchor made an invalid log valid"

    def change(self, provider, state: dict, name: Path) -> None:
        content = state.get(name) or b""
        kind = provider.ConsumeIntInRange(0, 13)
        lines = content.splitlines(keepends=True)
        if kind == 0:  # overwrite, insert or remove bytes
            at = provider.ConsumeIntInRange(0, len(content))
            end = at + provider.ConsumeIntInRange(0, 40)
            state[name] = content[:at] + provider.ConsumeBytes(40) + content[end:]
        elif kind == 1:
            state[name] = content[: provider.ConsumeIntInRange(0, len(content))]
        elif kind == 2:
            state[name] = state.get(self.names[provider.ConsumeIntInRange(0, 5)])
        elif kind == 3:
            state[name] = None
        elif kind == 4 and lines:  # remove or repeat a line
            at = provider.ConsumeIntInRange(0, len(lines) - 1)
            lines[at : at + 1] = [lines[at]] * provider.ConsumeIntInRange(0, 2)
            state[name] = b"".join(lines)
        elif kind == 5 and lines:  # change a field and repair the hash
            at = provider.ConsumeIntInRange(0, len(lines) - 1)
            try:
                entry = r.Entry.from_line(lines[at])
            except r.FormatError:
                return
            field = provider.PickValueInList(["actor", "event_type", "description", "mac"])
            values = ["", "tamperlog.close", "tamperlog.open", "0" * 64, "x"]
            value = "0" * 64 if field == "mac" else provider.PickValueInList(values)
            entry = replace(entry, **{field: value})
            lines[at] = replace(entry, entry_hash=entry.compute_hash()).to_line()
            state[name] = b"".join(lines)
        elif kind == 6:  # change a head
            try:
                head = r.Head.from_bytes(content)
            except r.FormatError:
                return
            size = provider.ConsumeIntInRange(0, 6)
            state[name] = replace(head, size=size).to_bytes()
        elif kind == 7:
            state[name] = content + provider.ConsumeBytes(20)
        elif kind >= 12:  # put back all segments, some a moment later than others
            at = provider.ConsumeIntInRange(0, len(self.earlier) - 2)
            for i, each in enumerate(self.names):
                if i % 2 == 0:
                    copy = self.earlier[at + provider.ConsumeIntInRange(0, 1)]
                state[each] = copy[each]
        elif kind >= 10:  # put back what was there earlier
            copy = provider.PickValueInList(self.earlier)
            first = self.names.index(name) // 2 * 2
            for each in self.names[first : first + 2] if kind == 10 else [name]:
                state[each] = copy[each]
        elif kind >= 8:  # remove a whole segment, or put another one there
            at = self.names.index(name) // 2 * 2
            other = provider.ConsumeIntInRange(0, 2) * 2
            for i in (0, 1):
                source = self.names[other + i]
                state[self.names[at + i]] = state.get(source) if kind == 9 else None


def fuzz_witness(data: bytes) -> None:
    provider = atheris.FuzzedDataProvider(data)
    log = FILES.path
    state = FILES.genuine
    heads = [r.Head.from_bytes(state[head_path(segment_path(log, n))]) for n in (1, 2, 3)]
    old = provider.PickValueInList(heads)
    new = replace(
        provider.PickValueInList(heads),
        size=provider.ConsumeIntInRange(0, 9),
        root=provider.PickValueInList([h.root for h in heads] + ["0" * 64]),
    )
    openings = [json.loads(state[segment_path(log, n)].splitlines()[0]) for n in (1, 2, 3)]
    opening = provider.PickValueInList([None, {}, *openings])
    if opening and provider.ConsumeBool():
        opening = {**opening, "metadata": provider.PickValueInList([{}, {"segment": 2}, []])}
    proof = [
        provider.ConsumeUnicodeNoSurrogates(4)
        if provider.ConsumeBool()
        else provider.ConsumeBytes(32).hex()
        for _ in range(provider.ConsumeIntInRange(0, 6))
    ]
    try:
        _check_growth(old, new, proof, opening)
    except Conflict:
        return
    # No proof can be guessed, so only the same state is accepted.
    assert (old.log_id, old.size, old.root) == (new.log_id, new.size, new.root)


if __name__ == "__main__":
    kind = sys.argv.pop(1)
    FILES = Files() if kind != "records" else None
    target = {"records": fuzz_records, "files": FILES, "witness": fuzz_witness}[kind]
    arguments = [*sys.argv, "-max_len=8192", "-len_control=0"]
    # Without a start, the fuzzer spends most of its time on inputs that change nothing.
    seeds = Path(tempfile.mkdtemp())
    if kind == "records":
        lines = [x for f in SEEDS.glob("*.jsonl*") for x in f.read_bytes().splitlines()]
    else:
        lines = [random.Random(n).randbytes(100) for n in range(1500)]  # noqa: S311
    for n, line in enumerate(lines):
        (seeds / str(n)).write_bytes(line)
    arguments.append(str(seeds))
    atheris.Setup(arguments, target)
    try:
        atheris.Fuzz()
    finally:
        shutil.rmtree(seeds)
        if FILES:
            shutil.rmtree(FILES.folder)

# File format, version 2

A log is two files: `NAME` with the entries and `NAME.head` with the head. `NAME.lock` is empty and only used for locking. A log that was rotated has more [segments](#segments), and each segment is such a pair of files. A log that was never rotated has no trace of segments.

The files in [vectors](vectors) are an example log that covers the rules below. A second implementation can use them to check itself. The tests of this project rebuild them byte for byte.

## Canonical JSON

Every record is one JSON object, written in exactly one way. A reader must refuse a record that is written differently, for example with repeated keys or with spaces.

- Keys are sorted by Unicode code point, at every level. This is also the order of their UTF-8 bytes. It is not the UTF-16 order of RFC 8785.
- There are no spaces outside of text.
- Text is ASCII. `"` and `\` are written `\"` and `\\`. The control characters with a short form are written `\b`, `\f`, `\n`, `\r` and `\t`. Every other character outside of U+0020 to U+007E is written `\uXXXX` in lower-case hexadecimal, as a surrogate pair above U+FFFF. `/` is not escaped.
- Text must be valid Unicode. Half of a surrogate pair is refused.
- Integers have no exponent, no fraction, no leading zeros and no `-0`. In `metadata` they can have up to 4,300 digits, so use text for large ones if other languages read the log.
- Other numbers are 64-bit floating point, written as Python's `repr` does: the shortest digits that give the same value back, always with `.0` or an exponent, and with an exponent of at least two digits below 1e-4 and from 1e16 (`1.0`, `1e-07`, `1e+16`). `NaN` and infinity are refused. **Other languages write these differently, so prefer integers and text in `metadata`.**
- `metadata` has at most 64 levels of objects and lists, counting itself.

## Entry

One line per entry, ending with `\n`, at most 1,048,576 bytes with the `\n`. All fields are required and no others are allowed. Integers outside of `metadata` are from 0 to 2^63 - 1. Hexadecimal is lower case.

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | `2` |
| `seq` | integer | Position, from 0 |
| `id` | text | UUID |
| `time_ns` | integer | Nanoseconds since 1970, from the local clock |
| `event_type`, `actor`, `description` | text | |
| `metadata` | object | |
| `prev_hash` | hex | `entry_hash` of the entry before it, or the genesis hash |
| `entry_hash` | hex | `SHA-256(content)` |
| `mac` | hex | `HMAC-SHA256(key, "tamperlog-entry" 0x00 content)` |

`content` is the canonical JSON of the entry without `entry_hash` and `mac`. The genesis hash is `SHA-256("tamperlog-genesis" 0x00 log_id)`, which ties the entries to one log. It hashes the 32 characters of `log_id`, not the 16 bytes that they stand for. `0x00` is a single zero byte. `key` is the 32 bytes themselves, not their hexadecimal form.

## Head

| Field | Type | Meaning |
|---|---|---|
| `v` | integer | `2` |
| `log_id` | hex | 16 random bytes, chosen when the log is created |
| `size` | integer | Number of entries |
| `root` | hex | Merkle root of RFC 9162, section 2.1.1. The data of leaf *i* is the 32 bytes of `entry_hash` *i* |
| `last_hash` | hex | `entry_hash` of the last entry, or the genesis hash |
| `time_ns` | integer | When the head was written |
| `mac` | hex | `HMAC-SHA256(key, "tamperlog-head" 0x00 content)` |
| `signature` | hex | Ed25519 signature of `"tamperlog-head" 0x00 content`, or empty |

Here `content` is the canonical JSON of the head without `mac` and `signature`. The head is one line that ends with `\n`.

The signature covers the entries through `root`, but not the `mac` of each entry or of the head. Somebody who verifies with the public key alone does not notice a changed `mac`. That changes nothing that the log says.

**A reader that was given a public key must refuse entries of a signed log that the head does not count,** also if their `mac` is right. Otherwise, somebody who has the MAC key and any old signed head could put that head back and write everything after it again.

## Segments

A rotation finishes the current segment and continues in a new one. The keys can change only there. Rotation adds no fields, so whoever can check one file can check every segment by itself.

The first segment is `NAME`. Segment 2 is `NAME.000002` with the head `NAME.000002.head`, and so on: the number has six digits, or more from 1,000,000 on. No file is ever renamed. Every segment has a `log_id` of its own, starts again with `seq` 0, and follows all the rules above. `NAME.lock` serves all segments.

Event types that start with `tamperlog.` are reserved. There are two, and any other is an error. Both have the `actor` `tamperlog` and an empty `description`. A reader looks only at their `metadata`, which has exactly these fields:

**`tamperlog.close`** is the last entry of every segment except the newest. It is made with the old keys and names the next segment.

| Field | Meaning |
|---|---|
| `next_log_id` | `log_id` of the next segment |
| `next_mac_key` | Name of its MAC key |
| `next_public_key` | Its Ed25519 public key, 32 bytes in hexadecimal, or empty if it is not signed |

**`tamperlog.open`** is entry 0 of every segment except the first. It is made with the new keys.

| Field | Meaning |
|---|---|
| `segment` | Number of this segment, from 2 |
| `previous` | Object with `log_id`, `size`, `root` and `last_hash` of the finished segment, as in its last head, and its `mac_key` and `public_key`, named as above |

The name of a MAC key is `HMAC-SHA256(key, "tamperlog-key-id" 0x00)` in hexadecimal. It does not reveal the key.

A reader checks each segment by itself, and then that:

1. the numbers have no gaps, and every segment has the number that its `tamperlog.open` says. The first has no such entry,
2. every segment except the newest ends with `tamperlog.close`, and the newest does not. **A closed segment without a next one means that somebody removed segments,**
3. both entries describe their neighbour exactly, including its keys,
4. the newest segment uses the current keys, and
5. every older key that the reader was given made at least one segment. Otherwise, a thief of the current keys could have written everything again with those.

A reader without the key of an older segment can still trust that segment, because the `previous` of the next one commits to all of its entries. But then the current keys are enough to rewrite it.

A program that knows only single files must not read or continue a file that contains a reserved event type.

### Rotating

Under the lock: first write the next segment completely, with its `tamperlog.open` and its head. Then append `tamperlog.close` to the old segment and write its last head. After a crash:

- If the old segment has no `tamperlog.close`, the next segment holds at most its first entry. The next writer removes it. If it holds more, or if its head counts more than one entry, that is an error. A verifier mentions the unfinished segment and then ignores it completely: it must not answer for an anchor or for an old key.
- If the old segment has it but its head does not count it yet, a writer with the old keys updates that head. In a signed log it removes the entry instead, as [below](#writing), and then the next segment.

## Writing

1. Take the lock on `NAME.lock`.
2. Read and check lines that other processes added. Refuse to write if anything is wrong.
3. Cut off an interrupted write, as described below. It was never confirmed to a caller.
4. Write the entry and flush it to disk.
5. Write the new head to a temporary file, flush it, and rename it over the old one.

After a crash between steps 4 and 5, the file has one entry more than its head counts. No caller got a confirmation for it.

- In a log without signatures, the entry is authentic, and the next writer updates the head.
- In a signed log, the next writer removes the entry. It must never sign it: the `mac` only proves that somebody with the MAC key wrote it. If there is more than one such entry, that is no crash, and the writer stops.

## Interrupted writes

The end of the file is an interrupted write, and not damage, in two cases:

- The last line has no `\n`, and all entries that the head counts are before it.
- The last line is number `size` of the head, counted from 0, and is not a valid record. After a power cut, the end of a line can be on disk while its start is not.

A verifier mentions it and a writer removes it. This hides nothing: the head never covered that line.

## Reading while others write

Take a shared lock on `NAME.lock` while you read the head and the length of `NAME`. Then read only that many bytes. Without the lock, the entries can be newer than the head. If you copy a log that is in use, hold the same lock during the copy: `flock -s NAME.lock cp NAME NAME.head /elsewhere/`.

## Stability

Any change to these rules gets a new number in `v`. Until 2.0.0 is released, the rules can still change. Segments were added before that release. They leave every older file valid.

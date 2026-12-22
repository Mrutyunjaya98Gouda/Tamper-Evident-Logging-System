# File format, version 2

A log is two files: `NAME` with the entries and `NAME.head` with the head. `NAME.lock` is empty and only used for locking.

The files in [vectors](vectors) are an example log that covers the rules below. A second implementation can use them to check itself. The tests of this project rebuild them byte for byte.

## Canonical JSON

Every record is one JSON object, written in exactly one way. A reader must refuse a record that is written differently, for example with repeated keys or with spaces.

- Keys are sorted by Unicode code point, at every level. This is also the order of their UTF-8 bytes. It is not the UTF-16 order of RFC 8785.
- There are no spaces outside of text.
- Text is ASCII. `"` and `\` are written `\"` and `\\`. The control characters with a short form are written `\b`, `\f`, `\n`, `\r` and `\t`. Every other character outside of U+0020 to U+007E is written `\uXXXX` in lower-case hexadecimal, as a surrogate pair above U+FFFF. `/` is not escaped.
- Text must be valid Unicode. Half of a surrogate pair is refused.
- Integers have no exponent, no fraction, no leading zeros and no `-0`. They have no size limit in `metadata`, so use text for large ones if other languages read the log.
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

The signature covers the entries through `root`, but not the `mac` of each entry. Somebody who verifies with the public key alone does not notice a changed `mac`. That changes nothing that the log says.

## Writing

1. Take the lock on `NAME.lock`.
2. Read and check lines that other processes added. Refuse to write if anything is wrong.
3. Cut off an interrupted write, as described below. It was never confirmed to a caller.
4. Write the entry and flush it to disk.
5. Write the new head to a temporary file, flush it, and rename it over the old one.

After a crash between steps 4 and 5, the log has one authentic entry more than its head. The next writer updates the head. If `append` raises an error in step 5, the entry is in the log even though the caller saw an error.

## Interrupted writes

The end of the file is an interrupted write, and not damage, in two cases:

- The last line has no `\n`, and all entries that the head counts are before it.
- The last line is number `size` of the head, counted from 0, and is not a valid record. After a power cut, the end of a line can be on disk while its start is not.

A verifier mentions it and a writer removes it. This hides nothing: the head never covered that line.

## Reading while others write

Take a shared lock on `NAME.lock` while you read the head and the length of `NAME`. Then read only that many bytes. Without the lock, the entries can be newer than the head. If you copy a log that is in use, hold the same lock during the copy: `flock -s NAME.lock cp NAME NAME.head /elsewhere/`.

## Stability

Any change to these rules gets a new number in `v`. Until 2.0.0 is released, the rules can still change.

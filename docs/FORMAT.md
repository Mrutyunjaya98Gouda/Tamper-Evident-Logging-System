# File format, version 2

A log is two files: `NAME` with the entries and `NAME.head` with the head. `NAME.lock` is empty and only used for locking.

## Canonical JSON

Records are JSON objects with sorted keys, no spaces, ASCII only (`\uXXXX` for the rest), and no `NaN` or infinity. Numbers are written as Python's `json` module writes them. A record that is not in exactly this form is invalid, so there is only one way to write each record.

## Entry

One line per entry, ending with `\n`, at most 1 MB.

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

`content` is the canonical JSON of the entry without `entry_hash` and `mac`. The genesis hash is `SHA-256("tamperlog-genesis" 0x00 log_id)`, which ties the entries to one log.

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

Here `content` leaves out `mac` and `signature`.

## Writing

1. Take the lock on `NAME.lock`.
2. Read and check lines that other processes added. Refuse to write if anything is wrong.
3. Cut off a last line without `\n`. It was never confirmed to a caller.
4. Write the entry and flush it to disk.
5. Write the new head to a temporary file, flush it, and rename it over the old one.

After a crash between steps 4 and 5, the log has one authentic entry more than its head. The next writer updates the head. If `append` raises an error in step 5, the entry is in the log even though the caller saw an error.

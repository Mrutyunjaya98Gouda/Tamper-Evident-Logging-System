# Test vectors for format version 2

| Item | Value |
|---|---|
| MAC key | the 32 bytes `00 01 02 ... 1f` |
| Ed25519 private key | the 32 bytes `20 21 22 ... 3f` |
| Ed25519 public key | `29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7` |

These keys are public. Never use them for a real log.

`example.jsonl` has five entries: plain text, characters that need escapes, key order, numbers, and nesting. `example.jsonl.head` is its head. `test_the_published_vectors` in `tests/test_format.py` creates both.

## A rotated log

`rotated.jsonl`, `rotated.jsonl.000002` and `rotated.jsonl.000003`, each with its head, are one log with three [segments](../FORMAT.md#segments). The first rotation kept the keys above. The second one changed them:

| Item of segment 3 | Value |
|---|---|
| MAC key | the 32 bytes `40 41 42 ... 5f` |
| Ed25519 private key | the 32 bytes `60 61 62 ... 7f` |

`test_the_published_vectors_with_segments` creates these files.

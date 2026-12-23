# Threat model

## What is protected

That the log says what was written to it: no entry is changed, removed, reordered or inserted unnoticed. **Noticed** means that `tamperlog verify` reports it. Nothing here prevents a change, and nothing hides the content of the log.

## Parts and trust

```mermaid
flowchart LR
    app[Applications] -- write token --> server
    reader[Readers] -- read token --> server
    subgraph log machine
        server[tamperlog serve] --> files[(Segments and heads)]
        keys[/MAC key, signing key/] --> server
    end
    subgraph second machine
        witness[tamperlog witness] --> heads[(Heads)]
    end
    server -- head and proof --> witness
    auditor[Auditor: public keys, old MAC keys] -- verify --> files
    heads -- anchors --> auditor
```

An auditor trusts the keys and the anchors that they hold, and this program on their own machine. They do not trust the files, the server, or the answer of `GET /verify`, which comes from the machine that they are checking.

## Attackers

| Attacker | Can do | Is noticed with | Tests |
|---|---|---|---|
| Can change the files, has no key | Change, remove, reorder or insert entries. Remove, exchange or shorten segments | The current MAC key or public key | `test_tampering.py`, `test_segments.py`, fuzz target `files` |
| Same, and copied the files earlier | Put back log and head together | An anchor, or the process that is still running | `test_a_rollback_with_an_old_head_needs_an_anchor_or_a_live_process`, `test_a_rollback_is_refused_and_can_be_proven` |
| Has the MAC key, but not the signing key | Write entries with valid tags, and put back old signed heads | The public key, with or without the MAC key. A writer does not sign their entries | `test_partial_thieves.py`, `test_an_outsider_can_verify_with_the_public_key_only` |
| Took over the log machine, has all current keys | Rewrite everything since the last change of keys | Anchors, for everything before the last one | `test_a_new_log_under_the_same_name_is_refused`, `test_a_rewritten_older_segment_is_refused` |
| Same | Rewrite segments from before the last change of keys | The old MAC keys or old public keys, if they were taken off the machine | `test_the_newest_keys_cannot_rewrite_older_segments`, `test_the_newest_keys_cannot_shorten_an_older_segment`, `test_the_newest_keys_never_change_an_older_segment` |
| Can change the files, and has another log with the same keys | Put that log in the place of this one | An anchor. Better, give every log its own keys | `test_a_replaced_log` |
| Found a retired key | Nothing that is accepted | The current key | `test_a_retired_key_is_worthless` |
| Has the write token | Add entries, also false or very many ones. Cannot read, change or remove | Not an attack on the log. The entries stay | `test_writers_cannot_read_and_readers_cannot_write` |
| Has the token of the witness | Send false heads, so that the real log is refused | The refusal. False heads never make a changed log valid | `test_wrong_proofs_are_refused`, `test_access_to_the_witness` |
| Controls the network to the witness | Stop the anchors. Without the certificate of the witness, neither read the token nor answer for it | `anchoring` in `GET /health` | `test_anchoring_in_the_background`, `test_the_token_is_not_sent_in_the_clear_or_to_strangers` |
| Took over the witness | Forget or change heads | The heads have tags and signatures of the log. Missing ones are not noticed | None |

## What is not protected

- **Entries after the last anchor**, if the attacker has the current keys. Shorter times between anchors and more frequent changes of keys make this window smaller.
- **The truth of an entry.** An application can lie, and an attacker who controls an application can stop its messages.
- **The time of an entry.** It comes from the clock of the log machine. A witness adds the time when it got a head, by its own clock, so the entries before that head are not younger.
- **Privacy.** Entries are plain JSON. An ID or a hash can also confirm a guess.
- **Availability.** Whoever can write to the disk can delete the log. That is noticed, but the entries are gone without a backup.
- **An attacker on the auditor's machine**, or both machines at once.
- **Several machines that write to one log.** The file lock works on one machine only. Do not use a network drive.
- **Quantum computers** could forge Ed25519 signatures. The hashes and tags would still hold.

## Cryptography

SHA-256, HMAC-SHA256 and Ed25519, from Python's standard library and the `cryptography` package. Nothing was invented except the way they are put together, which [FORMAT.md](FORMAT.md) describes. Every use of a key covers a different fixed text first, so a tag for one kind of record is never valid for another. The Merkle tree is that of RFC 9162 and is tested with the published Certificate Transparency vectors.

There has been no independent security review.

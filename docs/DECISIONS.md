# Decisions

Why the project is the way it is. Newest first.

## What a signature does not cover does not count

After a crash, a log can have one entry that its head does not count yet. The MAC proves that somebody with the key wrote it, so the first version kept it, and the next writer signed it. The review before 2.0.0 showed that this gave the signature away: with the MAC key and any old signed head, which every client gets as a receipt, somebody could write everything after that head again. The verifier called it valid if it had both keys, and refused it only if it had just the public one.

Now a signed log loses such an entry. That is allowed, because `append` had not returned. The alternative, to sign the next head before the entry is written, needs one more flush for each entry or a new file.

## The witness checks proofs, not signatures

It has no keys of the log, so there is nothing to steal and nothing to change at a rotation. Its protection is that it never forgets. The idea is that of witnesses in [Certificate Transparency and tile-based logs](https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md). Their formats are not used here: they describe one tree without segments, and need signed heads.

The witness stores heads in a text file that is itself an anchor file, so a verification needs no running service.

## Anchoring never blocks writing

An unreachable witness must not stop an audit log, because an attacker could then switch off logging by cutting the network. A refusal does not stop it either: new entries are evidence too.

## A new key starts a new segment

Key rotation and splitting a large log are one operation. A segment has one MAC key and at most one signing key, so nothing inside a file has to say which key belongs to which entry.

Every segment is a complete log of its own, with a Merkle tree and a head. The alternative was one tree over all files. It would allow one proof across segments, but it needs new fields in the head, and an old file could not be checked without the state of all earlier ones. Now a segment can be moved to an archive and still be checked there, and programs that already read the format need no change.

## Segments are linked in both directions

The link back lets the current key vouch for the whole history. The link forward, made with the old key, is what shows that newer segments were removed: otherwise, deleting the newest files would leave a valid, shorter log, without the attacker needing an old copy of anything.

## The next segment is written before the old one is closed

A crash can then never leave a closed segment without a next one. That state always means tampering, and a writer never repairs it. In the other order, a deleted segment would look like a crash.

## No file is renamed

Many tools rename the current file. That needs several steps that a crash can separate. Here, the current segment is the one with the highest number.

## Old keys never lend trust to new ones

The closing entry names the next keys, but a verifier trusts only the keys that it was given. Following the names automatically would let a thief of a retired key introduce new ones. Every old key that was given must have made a segment, because Linux's journald once accepted old entries that were sealed again with a newer key ([CVE-2023-31439](https://eprint.iacr.org/2023/867)).

## A signed log can only be opened for writing with its signing key

Otherwise the next head has no signature, and only somebody who checks signatures would notice. Starting to sign, or using another key, takes a rotation.

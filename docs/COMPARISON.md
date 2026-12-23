# Compared with other tools

As of December 2026. **The other tools were not run for this page.** What it says about them comes from their own documentation or from the linked research. What it says about this project is tested here, and each statement names the test.

| | This project | [systemd-journald with sealing](https://man.archlinux.org/man/journald.conf.5.txt) | [immudb](https://github.com/codenotary/immudb) | [Tessera](https://github.com/transparency-dev/tessera) |
|---|---|---|---|---|
| What it is | Python library, command and small server for one audit log | The log of a Linux system, with a sealing option | Database with key-value, document and SQL access | Go library to build transparency logs |
| Protected from | Every entry, when `append` returns | A seal, [every 15 minutes by default](https://learn.netdata.cloud/docs/logs/systemd-journal-logs/forward-secure-sealing-fss-in-systemd-journal) | The state that a client or [auditor](https://docs.immudb.io/master/production/auditor.html) saw last | The checkpoint that a client or witness saw last |
| Newest entries cut off, by somebody without a key | Noticed from the files alone: `test_removing_the_newest_entries` | [Not noticed in the cases of CVE-2023-31438](https://eprint.iacr.org/2023/867.pdf), according to its authors. systemd did not accept it as a vulnerability. We did not check newer versions | Needs the [state that a client keeps](https://docs.immudb.io/1.9.6/management/state) | Needs a checkpoint kept elsewhere |
| Everything put back to an earlier copy | Needs an anchor or a witness | Not looked at | Needs the state that a client keeps | Needs a checkpoint or a witness |
| Past entries after the machine was taken over | Safe up to the last anchor or [change of keys](../README.md#rotation), which you start | Meant to be safe up to the last seal, by itself | Safe up to the last state kept elsewhere | Safe up to the last checkpoint kept elsewhere |
| Witness | Own simple protocol, one witness | None | Auditor | [C2SP standard](https://github.com/C2SP/C2SP/blob/main/tlog-witness.md), a policy can ask for several |
| Speed | [Hundreds of entries a second](../README.md#speed), each one on the disk | Not looked at | States more than 1,000,000 a second in batches | Made for public logs of the web |
| Check without the program | `sha256`, HMAC and [three pages of rules](FORMAT.md). A second implementation is in `test_format.py` | `journalctl` | Client libraries | Standard formats, several implementations |
| Licence | Apache-2.0 | LGPL-2.1-or-later | Business Source License 1.1 | Apache-2.0 |
| Used and reviewed by others | **No** | Yes. Its sealing was studied in the paper above | Yes | Yes. Its team calls it production ready |

## What this project does better

One thing, and only for this purpose: **an ordinary log file that shows by itself, without a server, a database or a copy elsewhere, that its newest entries were cut off, from the first entry on.** No time passes between writing an entry and protecting it.

## When to take something else

- **More than some hundred entries a second, queries, or several machines that write:** immudb, or another database.
- **A public log that many people watch:** Tessera. Its witnesses follow a standard, and you need not trust one operator.
- **The messages of a Linux system:** journald is already there. Its keys change by themselves, which is stronger than a rotation that somebody must remember. Send the messages to another machine too.
- **An attacker who has your keys from the start:** no local log helps. Send the entries to a machine that the attacker cannot reach.
- **You need software with a track record:** this one has none, and no independent security review.

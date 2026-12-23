# Running tamperlog as a service

## Set-up with systemd

This was tested on Ubuntu 24.04, by the job `service` in [CI](../.github/workflows/ci.yml). Run it as root in a clone of the repository.

<!-- setup -->
```bash
python3 -m venv /opt/tamperlog
# The exact versions that were tested, checked by their hashes.
/opt/tamperlog/bin/pip install --require-hashes -r requirements/server.txt
/opt/tamperlog/bin/pip install --no-deps .

useradd --system --home-dir /var/lib/tamperlog --shell /usr/sbin/nologin tamperlog
useradd --system --home-dir /var/lib/tamperlog-witness --shell /usr/sbin/nologin tamperlog-witness
install -d -m 0750 -o tamperlog -g tamperlog /var/lib/tamperlog
install -d -m 0700 /etc/tamperlog /etc/tamperlog-witness

/opt/tamperlog/bin/tamperlog init /var/lib/tamperlog/audit.log --key-dir /etc/tamperlog --sign
chown tamperlog:tamperlog /var/lib/tamperlog/audit.log*
(umask 077
 openssl rand -hex 32 > /etc/tamperlog/write.token
 openssl rand -hex 32 > /etc/tamperlog/read.token
 openssl rand -hex 32 > /etc/tamperlog-witness/witness.token)

# The witness belongs on another machine. Here, it runs beside the log to try it out.
install -m 0600 /etc/tamperlog-witness/witness.token /etc/tamperlog/witness.token
mkdir -p /etc/systemd/system/tamperlog.service.d
cat > /etc/systemd/system/tamperlog.service.d/witness.conf <<'EOF'
[Service]
LoadCredential=witness.token:/etc/tamperlog/witness.token
Environment=TAMPERLOG_WITNESS_TOKEN_FILE=%d/witness.token
ExecStart=
ExecStart=/opt/tamperlog/bin/tamperlog serve /var/lib/tamperlog/audit.log \
    --key ${CREDENTIALS_DIRECTORY}/mac.key --signing-key ${CREDENTIALS_DIRECTORY}/signing.pem \
    --segment-mb 100 --witness http://127.0.0.1:8001 --name audit
EOF

install -m 0644 deploy/tamperlog.service deploy/tamperlog-witness.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tamperlog-witness tamperlog
```
<!-- end -->

For a witness on another machine, install only `tamperlog-witness.service` there, put a reverse proxy with TLS in front of it, and use its `https://` address in `witness.conf`. Plain `http://` is refused for any other machine.

Run commands that write to the log as the user `tamperlog`, or stop the service and correct the owner of new files afterwards. Commands that only read, such as `verify` and `backup`, can run as root.

## Settings

| Option of `tamperlog serve` | Default | Meaning |
|---|---|---|
| `--key`, `--signing-key` | none | Current keys. The second one is required if the log is signed |
| `--host`, `--port` | `127.0.0.1`, `8000` | Address. There is no TLS, so keep it local and use a reverse proxy |
| `--segment-mb` | off | Continue in a new file before one gets larger than this |
| `--verify-seconds` | 3600 | Time between two verifications of the whole log. 0 for never |
| `--witness`, `--name` | off, `log` | Address of a witness, and the name of this log there |
| `--anchor-seconds` | 60 | Time between two anchors |
| `--old-key`, `--first-segment` | none, 1 | For the regular verification after a [change of keys](#changing-the-keys) or [archiving](#archiving-old-files) |

| Environment | Meaning |
|---|---|
| `TAMPERLOG_WRITE_TOKEN`, `TAMPERLOG_READ_TOKEN` | Tokens of the API, at least 32 characters, not the same |
| `TAMPERLOG_WITNESS_TOKEN` | Token of the witness, the same on both sides |
| The same names with `_FILE` | Path of a file with the token. This wins |

Limits that cannot be set: 1 MB for a request, 1 MB for an entry on the disk, 256 connections at a time. More connections get status 503.

## Health and messages

`GET /health` needs no token. It answers 200 with `"status": "ok"`, or 503 with a list of `problems`:

| Problem | Meaning | What to do |
|---|---|---|
| `log` | The files are damaged, missing, or have other keys. Nothing is written | See [Troubleshooting](#troubleshooting) |
| `checking` | The last regular verification failed | Run `tamperlog verify`. Do not repair or delete anything before you copied the files |
| `anchoring` | The witness refused a head, or could not be reached several times | See the messages. A refusal means that the log was rolled back or changed |
| `disk space` | Less than 64 MB are free | Free some space. A full disk loses no confirmed entry, but new ones are refused |

Messages go to standard error, one JSON object per line. Alert on `"level": "critical"`: it always means possible tampering or wrong keys. Requests are logged without their query, because it can contain names.

## Backup and restore

```bash
tamperlog backup /var/lib/tamperlog/audit.log /backup/tamperlog --public-key signing.pub.pem
```

This works while the log is in use, and copies only files that changed. It refuses to change a backup if the log is not valid or does not continue it, because then one of the two was changed. **Give a key.** Without `--public-key` or `--key`, it cannot tell forged new entries from genuine ones. If the log is not signed, use `--key` on a machine that may know it. Back up the keys separately. A copy of the log beside its keys can be rewritten.

To restore, stop the service, move the damaged files away, copy the backup back, set the owner, and verify it with the anchors:

```bash
tamperlog verify /var/lib/tamperlog/audit.log --key /etc/tamperlog/mac.key --anchor audit.jsonl
```

If entries were added after the backup, the anchors show it, and the witness refuses the restored log. That is correct: entries are missing. Keep `audit.jsonl` of the witness as evidence, and continue with a new `--name` there.

## Changing the keys

```bash
systemctl stop tamperlog
tamperlog rotate /var/lib/tamperlog/audit.log --key /etc/tamperlog/mac.key \
    --signing-key /etc/tamperlog/signing.pem --new-key-dir /etc/tamperlog/new
```

Then move the old `mac.key` and `signing.pub.pem` to the machine that verifies, delete the old `signing.pem`, put the new files in their place, set the owner of the new log files, and start the service.

Do it regularly, and at once if a key may be known to somebody else. In that case, first compare the log with your anchors: a rotation does not repair what was changed before it.

## Archiving old files

Every file except the newest is finished. Move a finished file together with its `.head`, always the oldest first, and give the number of the first remaining one to `verify` and `serve`: `--first-segment 3`. The archived files can still be verified by themselves: `tamperlog verify archive/audit.log --key old-mac.key` reports a missing segment after the last one, and nothing else.

If you use anchors, archive a file only after its last head was anchored. A verification with `--first-segment` refuses anchors of archived segments, because it cannot tell them from those of a log that was replaced. Leave out exactly those whose segments are in the archive:

<!-- archive -->
```bash
grep -oh '"log_id":"[0-9a-f]*"' archive/audit.log*.head > archived-ids
grep -vFf archived-ids audit.jsonl > anchors.jsonl
```

## Access for an auditor

New files get the same mode as the current log file, at most `0640`. To let a group read them, set the group on the directory once:

```bash
chgrp auditors /var/lib/tamperlog /var/lib/tamperlog/audit.log*
chmod g+rxs /var/lib/tamperlog
chmod g+r /var/lib/tamperlog/audit.log*
```

An auditor needs only the public key: `tamperlog verify /var/lib/tamperlog/audit.log --public-key signing.pub.pem`.

## Upgrade and rollback

Stop the service, make a backup, install the new version, and start the service. The file format stays the same within version 2, so going back is the same with the old version. CI tests both directions with `tests/scripts/upgrade.sh`. Versions before segments cannot continue a log that was rotated.

## Checking a release

Every file of a release has a signed statement of the workflow and the commit that made it. With the [GitHub command line](https://cli.github.com):

```bash
gh release download v2.0.0 --repo Mrutyunjaya98Gouda/Tamper-Evident-Logging-System
sha256sum --check SHA256SUMS
gh attestation verify tamperlog-2.0.0-py3-none-any.whl --repo Mrutyunjaya98Gouda/Tamper-Evident-Logging-System
```

`tamperlog.cdx.json` lists what an installation with all extras contains.

## Troubleshooting

| Message | Reason |
|---|---|
| `The authentication tag of ... is wrong` | Another key, or a changed head. If a change of keys was interrupted, repeat the `rotate` command without `--new-key-dir`. It finishes the first attempt and then says that the log has new keys |
| `This log is signed. Give its signing key as well.` | Without it, the next head would have no signature |
| `The log has new keys since segment N` | Restart the program with the new keys |
| `Entries were removed from the end` | The log is shorter than its head says. This is no crash: a crash never removes confirmed entries |
| `Segment N is missing` | Files were removed, or archived. See [above](#archiving-old-files) |
| `not covered by the signed head` | One entry: a crash during a write that was never confirmed, and the next write removes it. If it says so again, or there are more, somebody with the MAC key wrote them |
| `made no segment here` | You gave an old key whose segments are not here. If they are not in an archive, the log was rewritten |
| `An anchor belongs to a different log, or to a segment that is not here` | The log was replaced, or the anchor is of an [archived](#archiving-old-files) segment |
| `The last line is incomplete` | A crash during a write that was never confirmed. The next write removes it |

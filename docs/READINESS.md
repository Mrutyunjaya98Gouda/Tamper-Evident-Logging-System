# Readiness

State: **every gate passes**, since the release of 2.0.0 on 23 December 2026. There has been no independent security review.

CI is [this workflow](../.github/workflows/ci.yml). Its newest runs are [here](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/ci.yml?query=branch%3Amain).

| Gate | Result | Evidence |
|---|---|---|
| 1. Function | Passed | The quick start of the README runs in CI as written (`tests/scripts/readme.sh`), and so does the set-up in [OPERATIONS.md](OPERATIONS.md) (`tests/scripts/service.sh`). Nothing is simulated |
| 2. Security | Passed | [THREAT_MODEL.md](THREAT_MODEL.md) names eleven attackers and the test for each. One has none: a witness that was taken over. A separate review before 2.0.0 found [two serious faults](../CHANGELOG.md), which are fixed |
| 3. Safe defaults | Passed | Listens on `127.0.0.1`. Two different tokens of at least 32 characters, or it does not start. Files have mode 0600. Under systemd, the service cannot read its key files (job `service`) |
| 4. Tests | Passed | Unit, integration, failure and attack tests. The build fails if less than 85 % of the branches of a critical module are covered (`tests/scripts/branches.py`). The parser, the verifier and the witness are fuzzed, guided by coverage, in every run and for 30 minutes each week |
| 5. Failure | Passed | Killed: `test_killed_writers_never_break_the_log`, and under systemd in the job `service`. Full disk: a real file system (`tests/scripts/full_disk.sh`). Lost network: `test_anchoring_in_the_background`. Corrupt input: fuzzing and `test_any_changed_byte_is_noticed`. Power cut: simulated by sectors (`test_power_cut.py`). **No real power was cut** |
| 6. Build | Passed | Dependencies are locked with hashes in `requirements/`. `./check.sh` builds and tests |
| 7. CI | Passed | Every job is green on `main`: Linux with Python 3.11 and 3.13, and macOS with 3.13 on Intel. The README names only these. Apple silicon has [its own workflow](../.github/workflows/apple-silicon.yml), because GitHub often has no machine for it |
| 8. Supply chain | Passed | `pip-audit` without a finding, actions pinned to commits, CodeQL, Dependabot, a wheel that builds twice to the same bytes. [2.0.0](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/releases/tag/v2.0.0) has an SBOM, checksums and provenance, and all were checked after publishing. CodeQL shows three warnings that are no faults: `keys.py` makes a public key readable on purpose, and the witness logs and returns only configured names and fixed texts |
| 9. Operation | Passed | JSON messages, `GET /health`, tested backup and restore (`test_operations.py`), upgrade and rollback with an older version (`tests/scripts/upgrade.sh`) |
| 10. Performance | Passed | `benchmarks/bench.py` and `benchmarks/load.py`. The numbers and the machine are in the [README](../README.md#speed) |
| 11. Release | Passed | [2.0.0](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/releases/tag/v2.0.0), with a [changelog](../CHANGELOG.md). The published wheel was installed in an empty `python:3.13-slim` container without a network: create, sign, rotate with new keys, serve, and notice a removed entry |
| 12. Documentation | Passed | [README](../README.md), [settings and troubleshooting](OPERATIONS.md), [architecture](THREAT_MODEL.md#parts-and-trust), [format](FORMAT.md), [decisions](DECISIONS.md), [SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md), [licence](../LICENSE) |

## Not tested

- Macs with Apple silicon, unless the newest run of [this workflow](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/actions/workflows/apple-silicon.yml) is green. A cancelled run proves nothing. The tests last passed there in [pull request 5](https://github.com/Mrutyunjaya98Gouda/Tamper-Evident-Logging-System/pull/5), with older code
- A real power cut, and drives that say that data is stored when it is not
- File systems other than ext4 and tmpfs on Linux, and network drives, which are not supported
- The server and the witness as services on macOS. Only the tests ran there
- Logs with more than 100,000 entries in one segment
- The services on other distributions than Ubuntu 24.04, and behind a real reverse proxy with TLS

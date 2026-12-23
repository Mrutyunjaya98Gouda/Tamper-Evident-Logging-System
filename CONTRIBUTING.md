# Contributing

`./check.sh` builds and tests everything that needs no root, as CI does. Some more tests change the system, so run them only on a throwaway machine: `sudo tests/scripts/full_disk.sh "$(which python)"` and `sudo tests/scripts/service.sh`.

- **Write the attack first.** A new protection needs a test that fails without it.
- **The file format is a promise.** The files in `docs/vectors` must stay the same byte for byte. Other programs read this format, so a change to `docs/FORMAT.md` needs a new version number and a reason in [docs/DECISIONS.md](docs/DECISIONS.md).
- **Fail closed.** If something cannot be checked, it is an error and not a note.
- Do not weaken a test to make a build pass.
- The core has no dependencies. Keep it so.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/). One pull request for each topic.

After a change of dependencies in `pyproject.toml`, write the locked versions again:

```bash
for set in dev "server --extra signing"; do
    uv pip compile --universal --python-version 3.11 --generate-hashes --no-header \
        pyproject.toml --extra $set -o "requirements/${set%% *}.txt"
done
```

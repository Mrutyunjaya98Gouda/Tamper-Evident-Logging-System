"""Command line interface."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import keys
from .anchor import Anchoring, AnchorRefused, Witness
from .files import head_path, segment_numbers, segment_path
from .log import IntegrityError, KeyChangedError, TamperEvidentLog
from .records import read_heads
from .verify import verify_log


def _open(args: argparse.Namespace) -> TamperEvidentLog:
    signing_key = keys.load_signing_key(args.signing_key) if args.signing_key else None
    segment_bytes = int(args.segment_mb * 1_000_000) if args.segment_mb is not None else None
    key = keys.load_mac_key(args.key)
    return TamperEvidentLog.open(args.log, key, signing_key, segment_bytes=segment_bytes)


def _new_keys(directory: Path, log: str, sign: bool):
    """Create a MAC key and perhaps a signing key in a directory away from the log."""
    if directory.resolve() == Path(log).resolve().parent:
        raise ValueError("Keep the key in a different directory from the log.")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    names = ["mac.key", *(["signing.pem", "signing.pub.pem"] if sign else [])]
    for name in names:
        if (directory / name).exists():
            raise FileExistsError(f"{directory / name} already exists.")
    signing_key = None
    if sign:
        signing_key = keys.create_signing_key(directory / names[1], directory / names[2])
    return keys.create_mac_key(directory / names[0]), signing_key


def _init(args: argparse.Namespace) -> int:
    directory = Path(args.key_dir)
    # Checked before any key is written, so that a failed attempt can be repeated.
    if not Path(args.log).parent.is_dir():
        raise FileNotFoundError(f"The directory {Path(args.log).parent} does not exist.")
    if numbers := segment_numbers(args.log):
        raise FileExistsError(f"{segment_path(args.log, numbers[0])} already exists.")
    TamperEvidentLog.create(args.log, *_new_keys(directory, args.log, args.sign))
    print(f"Created {args.log}. Keys are in {directory}.")
    return 0


def _append(args: argparse.Namespace) -> int:
    metadata = json.loads(args.metadata)
    if not isinstance(metadata, dict):
        raise ValueError("--metadata must be a JSON object")
    entry = _open(args).append(args.event_type, args.actor, args.description, metadata)
    print(f"{entry.seq} {entry.id}")
    return 0


def _rotate(args: argparse.Namespace) -> int:
    log = _open(args)
    key = signing_key = None
    if args.new_key_dir:
        directory = Path(args.new_key_dir)
        key, signing_key = _new_keys(directory, args.log, args.sign or bool(args.signing_key))
        print(f"New keys are in {directory}.")
    elif args.sign:
        raise ValueError("--sign needs --new-key-dir")
    try:
        log.rotate(key, signing_key)
    except BaseException:
        if key is not None:
            print(
                f"The rotation failed. Keep both sets of keys until 'tamperlog verify {args.log}' "
                "is valid with one of them.",
                file=sys.stderr,
            )
        raise
    print(f"The log continues in {segment_path(args.log, log.segment)}.")
    if key is not None:
        print("Use only the new keys from now on, and restart programs that write to this log.")
    return 0


def _head(args: argparse.Namespace) -> int:
    number = args.segment or max(segment_numbers(args.log), default=1)
    sys.stdout.write(head_path(segment_path(args.log, number)).read_text(encoding="ascii"))
    return 0


def _anchor(args: argparse.Namespace) -> int:
    witness = Witness(args.witness, args.name, os.environ.get("TAMPERLOG_WITNESS_TOKEN", ""))
    head = witness.anchor(_open(args))
    print(f"The witness knows the log up to entry {head.size} of its newest segment.")
    return 0


def _witness(args: argparse.Namespace) -> int:
    import uvicorn

    from .witness import create_witness

    token = os.environ.get("TAMPERLOG_WITNESS_TOKEN", "")
    uvicorn.run(create_witness(args.directory, args.name, token), host=args.host, port=args.port)
    return 0


def _verify(args: argparse.Namespace) -> int:
    result = verify_log(
        args.log,
        key=keys.load_mac_key(args.key) if args.key else None,
        public_key=keys.load_public_key(args.public_key) if args.public_key else None,
        old_keys=[keys.load_mac_key(path) for path in args.old_key],
        old_public_keys=[keys.load_public_key(path) for path in args.old_public_key],
        anchors=[head for path in args.anchor for head in read_heads(Path(path).read_bytes())],
        first_segment=args.first_segment,
    )
    if args.json:
        print(json.dumps({"valid": result.valid, **vars(result)}, indent=2))
    else:
        verdict = "VALID" if result.valid else "NOT VALID"
        segments = f" in {result.segments} segments" if result.segments > 1 else ""
        print(f"{verdict}: {result.size} entries{segments}, root {result.root}")
        for error in result.errors:
            print(f"  error: {error}")
        for note in result.notes:
            print(f"  note: {note}")
        if not args.anchor:
            print(
                "  note: No anchor was given, so a rollback of the log and its head is not covered."
            )
    return 0 if result.valid else 1


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .server import create_app

    tokens = {
        name: os.environ.get(f"TAMPERLOG_{name.upper()}_TOKEN", "") for name in ("write", "read")
    }
    log = _open(args)
    anchoring = None
    if args.witness:
        token = os.environ.get("TAMPERLOG_WITNESS_TOKEN", "")
        anchoring = Anchoring(log, Witness(args.witness, args.name, token), args.anchor_seconds)
    app = create_app(
        log, write_token=tokens["write"], read_token=tokens["read"], anchoring=anchoring
    )
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tamperlog", description="Tamper-evident audit log")
    commands = parser.add_subparsers(required=True, metavar="COMMAND")

    def command(name: str, run, text: str, writes: bool = False) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.add_argument("log", help="path of the log file")
        sub.set_defaults(run=run)
        if writes:
            sub.add_argument("--key", required=True, help="MAC key file")
            sub.add_argument("--signing-key", help="Ed25519 private key (PEM)")
            sub.add_argument(
                "--segment-mb", type=float, help="start a new segment before one gets larger"
            )
        return sub

    sub = command("init", _init, "Create a log and its keys")
    sub.add_argument("--key-dir", required=True, help="where to put the keys, away from the log")
    sub.add_argument("--sign", action="store_true", help="also create an Ed25519 key pair")

    sub = command("append", _append, "Add an entry", writes=True)
    sub.add_argument("event_type")
    sub.add_argument("actor")
    sub.add_argument("description", nargs="?", default="")
    sub.add_argument("--metadata", default="{}", help="JSON object")

    sub = command("rotate", _rotate, "Finish the file and continue in a new one", writes=True)
    sub.add_argument("--new-key-dir", help="also change the keys, and put the new ones here")
    sub.add_argument("--sign", action="store_true", help="start to sign a log without signatures")

    sub = command("head", _head, "Print the current head. Store it somewhere else as an anchor")
    sub.add_argument("--segment", type=int, help="default: the newest")

    sub = command("verify", _verify, "Check the log on disk. Exit status 1 means tampering")
    sub.add_argument("--key", help="MAC key file: checks every entry")
    sub.add_argument("--public-key", help="Ed25519 public key (PEM): checks the head's signature")
    for name in ("--old-key", "--old-public-key"):
        sub.add_argument(name, action="append", default=[], help="a key from before a rotation")
    sub.add_argument("--first-segment", type=int, default=1, help="older ones are in an archive")
    sub.add_argument(
        "--anchor", action="append", default=[], help="a file with heads that were stored earlier"
    )
    sub.add_argument("--json", action="store_true")

    sub = command("anchor", _anchor, "Send the current head to a witness", writes=True)
    sub.add_argument("--witness", required=True, help="address, such as https://witness.example")
    sub.add_argument("--name", required=True, help="name of this log at the witness")

    sub = commands.add_parser("witness", help="Run a witness, on another machine than the log")
    sub.add_argument("directory", help="where to store the heads")
    sub.add_argument("--name", action="append", required=True, help="a log to accept")
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=8001)
    sub.set_defaults(run=_witness)

    sub = command("serve", _serve, "Run the REST API", writes=True)
    sub.add_argument("--host", default="127.0.0.1")
    sub.add_argument("--port", type=int, default=8000)
    sub.add_argument("--witness", help="send heads to this witness regularly")
    sub.add_argument("--name", default="log", help="name of this log at the witness")
    sub.add_argument("--anchor-seconds", type=float, default=60)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (IntegrityError, AnchorRefused) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyChangedError, ImportError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

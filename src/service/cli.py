"""Commands for operating the platform: keys, worker, audit and evaluation."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path

from src.config import load_config
from src.service.auth import ApiKeys
from src.service.gate import ROLES
from src.service.jobs import JobQueue, Worker
from src.service.observability import configure_logging
from src.service.settings import ServiceSettings
from src.service.store import AuditLog, StateStore

COMMANDS = ("keys", "worker", "audit", "evaluate")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="incident-agent")
    parser.add_argument("--config", default="config/agent_config.yaml")
    parser.add_argument("--output-dir", default=None)
    commands = parser.add_subparsers(dest="command", required=True)

    keys = commands.add_parser("keys", help="Manage API keys").add_subparsers(dest="action", required=True)
    create = keys.add_parser("create", help="Create a key and print it once")
    create.add_argument("--name", required=True, help="Person or system the key belongs to")
    create.add_argument("--role", required=True, choices=ROLES)
    keys.add_parser("list", help="List keys, without their secrets")
    keys.add_parser("revoke", help="Revoke a key").add_argument("key_id")

    commands.add_parser("worker", help="Run a worker without the web server")
    commands.add_parser("audit", help="Inspect the audit log").add_argument("action", choices=["verify", "show"])
    evaluate = commands.add_parser("evaluate", help="Score the pipeline on a set of labelled incidents")
    evaluate.add_argument("corpus", choices=["dev", "holdout", "formats", "blind"])
    evaluate.add_argument("--json", type=Path, default=None, help="Also write the full result to this file")
    return parser


def run(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    config = load_config(args.config)
    root = Path(args.output_dir or config.output.directory).resolve()
    if args.command == "evaluate":
        return _evaluate(args, config)
    store = StateStore.beside(root)
    if args.command == "keys":
        return _keys(args, ApiKeys(store))
    if args.command == "audit":
        log = AuditLog(store)
        if args.action == "show":
            for entry in reversed(log.entries(limit=100)):
                print(f"{entry['seq']:>6}  {entry['at'][:19]}  {entry['actor']:<20} {entry['action']:<20} {entry['subject']}")
            return 0
        check = log.verify()
        print(f"{'Intact' if check.intact else 'BROKEN'}: {check.records} record(s) verified, head {check.head[:16]}" + ("" if check.intact else f". Record {check.broken_at}: {check.reason}."))
        return 0 if check.intact else 1
    configure_logging()
    worker = Worker(config, root, JobQueue(store, ServiceSettings.from_env()))
    for name in ("SIGINT", "SIGTERM"):
        signal.signal(getattr(signal, name), lambda *_: worker._stop.set())
    worker.run_forever()
    return 0


def _keys(args: argparse.Namespace, keys: ApiKeys) -> int:
    if args.action == "create":
        try:
            print(keys.create(args.name, args.role))
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        print("Store this key now. It cannot be shown again.", file=sys.stderr)
        return 0
    if args.action == "list":
        for key in keys.list():
            print(f"{key['id']}  {key['role']:<9} {key['name']:<24} created {key['created_at'][:19]}" + (f"  revoked {key['revoked_at'][:19]}" if key["revoked_at"] else ""))
        return 0
    if keys.revoke(args.key_id):
        print("Revoked.")
        return 0
    print("There is no active key with that id.", file=sys.stderr)
    return 1


def _evaluate(args: argparse.Namespace, config) -> int:  # type: ignore[no-untyped-def]
    import tempfile

    from src.evaluation.runner import run_corpus

    if args.corpus == "dev":
        from src.evaluation.cases_dev import DEV_CASES as cases
    elif args.corpus == "blind":
        from src.evaluation.cases_blind import BLIND_CASES as cases
    elif args.corpus == "formats":
        from src.evaluation.cases_formats import FORMAT_CASES as cases
    else:
        from src.evaluation.cases_holdout import HOLDOUT_CASES as cases
    with tempfile.TemporaryDirectory() as folder:
        report = run_corpus(cases, config, Path(folder), name=args.corpus)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2, default=str))
    missed = [i["id"] for i in report["incidents"] if not i["passed"]]
    if missed:
        print(f"Missed: {', '.join(missed)}", file=sys.stderr)
    return 1 if missed else 0

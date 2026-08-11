from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .authority import AuthorityGrant, AuthorityStore
from .factory import build_governor
from .models import ActionProposal


def main() -> None:
    parser = argparse.ArgumentParser(prog="bell", description="BeLL point-of-no-return runtime governor")
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="audit an action proposal JSON")
    audit.add_argument("action")
    audit.add_argument("--policy", default="policies/default.yaml")
    audit.add_argument("--manifests", default="manifests")
    audit.add_argument("--grant", help="optional authority grant JSON")
    verify = sub.add_parser("verify-log", help="verify a SQLite event log hash chain")
    verify.add_argument("database")
    args = parser.parse_args()

    if args.command == "verify-log":
        from .eventlog import HashChainEventLog
        ok, count = HashChainEventLog(args.database).verify()
        print(json.dumps({"valid": ok, "events": count}))
        raise SystemExit(0 if ok else 1)

    action = ActionProposal.model_validate_json(Path(args.action).read_text(encoding="utf-8"))
    store = AuthorityStore()
    if args.grant:
        store.add(AuthorityGrant.model_validate_json(Path(args.grant).read_text(encoding="utf-8")))
    governor = build_governor(args.policy, args.manifests, store)
    result = governor.audit(action)
    print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()

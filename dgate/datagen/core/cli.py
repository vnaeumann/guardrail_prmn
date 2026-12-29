"""Command line interface: build, verify, audit.

Run with the core package on PYTHONPATH, for example::

    cd dgate && PYTHONPATH=datagen ../.venv/bin/python -m core.cli verify <batch>
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections import Counter
from pathlib import Path

import yaml

from .manifest import build_batch, iter_rows, load_manifest, verify_chain
from .schema import export_json_schema, sha256_hex


def _build(args: argparse.Namespace) -> int:
    for module in args.module:
        importlib.import_module(module)
    manifest = build_batch(
        generator_name=args.generator,
        out_dir=args.out,
        rows=args.rows,
        corpus_version=args.corpus_version,
        batch_id=args.batch_id,
        split=args.split,
        policy_version=args.policy_version,
        params=json.loads(args.params),
        licence=json.loads(args.licence) if args.licence else None,
        prev_manifest=args.prev_manifest,
    )
    print(
        json.dumps(
            {
                "batch_id": manifest["batch_id"],
                "drops": manifest["drops"],
                "payload_sha256": manifest["payload_sha256"],
                "requested": manifest["row_counts"]["requested"],
                "rows": manifest["row_counts"]["total"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _verify(args: argparse.Namespace) -> int:
    summaries = verify_chain(args.batches)
    print(json.dumps(summaries, indent=2, sort_keys=True))
    return 0


def _audit(args: argparse.Namespace) -> int:
    schema = export_json_schema(args.schema_out)
    summaries = verify_chain(args.batches)
    batches: list[dict[str, object]] = []
    for batch_dir, summary in zip(args.batches, summaries):
        label_rungs: Counter[str] = Counter()
        span_types: Counter[str] = Counter()
        actions: Counter[str] = Counter()
        licences: Counter[str] = Counter()
        teachers = 0
        for row in iter_rows(batch_dir):
            label_rungs[row.label.label_rung] += 1
            licences[row.licence.provider] += 1
            teachers += bool(row.provenance.teacher_model)
            for span in row.spans:
                span_types[span.type] += 1
                actions[span.action] += 1
        batches.append(
            {
                **summary,
                "actions": dict(sorted(actions.items())),
                "label_rungs": dict(sorted(label_rungs.items())),
                "licence_providers": dict(sorted(licences.items())),
                "span_types": dict(sorted(span_types.items())),
                "teacher_rows": teachers,
            }
        )
    print(
        json.dumps(
            {
                "schema_sha256": sha256_hex(
                    json.dumps(schema, sort_keys=True, separators=(",", ":"))
                ),
                "batches": batches,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="core.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="generate one batch")
    build.add_argument("--generator", required=True)
    build.add_argument("--out", required=True)
    build.add_argument("--rows", type=int, required=True)
    build.add_argument("--batch-id", default="v51")
    build.add_argument("--corpus-version", default="v5.1.0")
    build.add_argument("--split", default="train")
    build.add_argument("--policy-version", default="2026-12")
    build.add_argument("--params", default="{}", help="JSON object")
    build.add_argument("--licence", default=None, help="JSON object")
    build.add_argument("--prev-manifest", default=None)
    build.add_argument(
        "--module",
        action="append",
        default=[],
        help="import before lookup so decorators register (repeatable)",
    )
    build.set_defaults(handler=_build)

    verify = sub.add_parser("verify", help="verify batches and their hash chain")
    verify.add_argument("batches", nargs="+")
    verify.set_defaults(handler=_verify)

    audit = sub.add_parser("audit", help="summarise batches and export the schema")
    audit.add_argument("batches", nargs="*")
    audit.add_argument("--schema-out", default=None)
    audit.set_defaults(handler=_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except (ValueError, OSError, ImportError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

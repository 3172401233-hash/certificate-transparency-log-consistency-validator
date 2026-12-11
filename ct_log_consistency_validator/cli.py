import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .acceptance import print_summary, run_acceptance
from .errors import CTValidatorError
from .scenarios import (
    build_incident_scenarios,
    run_incident,
    run_memory_pressure_checks,
    run_naive_regional_divergence,
    run_unaffected_and_recovery,
)


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False))


def _add_acceptance_args(parser: argparse.ArgumentParser,
                         default_load: int = 1200) -> None:
    parser.add_argument("--load", type=int, default=default_load,
                        help="number of deterministic valid certificates")
    parser.add_argument("--seed", type=int, default=82301)
    parser.add_argument("--output", default="artifacts/ct-log-consistency-report.json")
    parser.add_argument("--result", default="artifacts/result.json")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ct-log-consistency-validator",
        description="Deterministic multi-CT-log inclusion-proof consistency validator",
    )
    parser.add_argument("--version", action="version",
                        version=f"ct-log-consistency-validator {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    acceptance = subparsers.add_parser("acceptance", help="run all gates and write reports")
    _add_acceptance_args(acceptance)

    demo = subparsers.add_parser("demo", help="run a smaller end-to-end demonstration")
    _add_acceptance_args(demo, default_load=300)
    demo.set_defaults(output=None, result=None)

    scenario = subparsers.add_parser("scenario", help="run one named incident scenario")
    scenario.add_argument("--name", required=True, help="scenario key or title substring")
    scenario.add_argument("--seed", type=int, default=82301)

    pressure = subparsers.add_parser("pressure", help="run bounded-memory probes")
    pressure.add_argument("--output", default="artifacts/ct-log-memory-pressure.json")

    return parser


def _find_scenario(name: str, seed: int):
    scenarios = build_incident_scenarios(seed)
    for scenario in scenarios:
        if name == scenario.key or name == scenario.title:
            return scenario
    for scenario in scenarios:
        if name.lower() in scenario.key.lower() or name in scenario.title:
            return scenario
    available = [scenario.key for scenario in scenarios]
    raise CTValidatorError(
        f"unknown scenario {name!r}; available: {', '.join(available)}",
        code="UNKNOWN_SCENARIO",
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command in ("acceptance", "demo"):
            report = run_acceptance(
                load=args.load,
                seed=args.seed,
                output_path=args.output,
                result_path=args.result,
                write_reports=args.command == "acceptance",
            )
            if args.command == "demo":
                _print_json({
                    "status": report["status"],
                    "summary": report["summary"],
                    "incident_keys": [item["key"] for item in report["incidents"]],
                })
            else:
                print_summary(report)
            return 0 if report["status"] == "PASS" else 1

        if args.command == "scenario":
            if args.name == "regional-divergence":
                _print_json(run_naive_regional_divergence(args.seed))
            elif args.name == "partition-recovery":
                _print_json(run_unaffected_and_recovery(args.seed))
            elif args.name == "memory-pressure":
                _print_json(run_memory_pressure_checks())
            else:
                scenario = _find_scenario(args.name, args.seed)
                _print_json(run_incident(scenario))
            return 0

        if args.command == "pressure":
            report = run_memory_pressure_checks()
            if args.output:
                import os
                path = os.path.abspath(args.output)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(report, handle, ensure_ascii=False, indent=2)
                    handle.write("\n")
            _print_json(report)
            return 0 if report["all_passed"] else 1

        parser.print_help()
        return 0
    except CTValidatorError as exc:
        print(f"error: [{exc.code}] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

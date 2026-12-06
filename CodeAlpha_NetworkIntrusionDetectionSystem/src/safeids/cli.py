"""CLI entry point."""
import argparse
import sys
from .detector import Config, analyze
from .events import read_eve
from .report import write_report

def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze a local Suricata EVE JSONL file offline; does not monitor or block traffic.")
    parser.add_argument("eve_file", help="path to local EVE JSON lines file")
    parser.add_argument("-o", "--output", default="safeids-report.json", help="output report path")
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--failed-threshold", type=int, default=5)
    parser.add_argument("--scan-threshold", type=int, default=10)
    parser.add_argument("--max-events", type=int, default=100000)
    args = parser.parse_args()
    try:
        config = Config(args.failed_threshold, args.scan_threshold)
        events = list(read_eve(args.eve_file, max_events=args.max_events))
        findings = analyze(events, config)
        write_report(findings, args.output, args.format)
    except (OSError, ValueError) as exc:
        print(f"safeids: error: {exc}", file=sys.stderr)
        return 2
    print(f"Analyzed {len(events)} events; wrote {len(findings)} findings to {args.output}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

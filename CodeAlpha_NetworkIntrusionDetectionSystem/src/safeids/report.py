"""Report serialization."""
import csv
import json
from pathlib import Path
from typing import Any

FIELDS = ("severity", "indicator", "explanation", "source", "destination", "first_seen", "last_seen", "event_count", "destination_ports")
def write_report(findings: list[dict[str, Any]], output: str | Path, fmt: str) -> None:
    path = Path(output)
    if fmt == "json":
        path.write_text(json.dumps({"finding_count": len(findings), "findings": findings}, indent=2) + "\n", encoding="utf-8")
    elif fmt == "csv":
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for item in findings:
                row = dict(item)
                row["destination_ports"] = ",".join(map(str, row["destination_ports"]))
                writer.writerow(row)
    else:
        raise ValueError("format must be csv or json")

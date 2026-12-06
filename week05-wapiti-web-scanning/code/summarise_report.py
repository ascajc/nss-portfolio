"""Turn one or two Wapiti JSON reports into readable tables.

Wapiti's HTML report is good for browsing, but it is hard to compare two
scans with it. This script reads the JSON version of the report and prints:
  1. the scan details (target, Wapiti version, date, pages crawled)
  2. one line per finding: severity, type, HTTP method, path, parameter
  3. if two reports are given, which findings appear in only one of them
     (used here to compare a logged-out scan with a logged-in scan)

Usage:
    python summarise_report.py reports/logged_out.json
    python summarise_report.py reports/logged_out.json reports/logged_in.json
    python summarise_report.py reports/logged_out.json --markdown > table.md
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

# Wapiti stores severity as a number. These names match the HTML report.
LEVELS = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}


def load(path):
    """Read a Wapiti JSON report and return it as a dictionary."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def findings(report, section="vulnerabilities"):
    """Flatten the report into a list of findings.

    In the JSON report, report["vulnerabilities"] maps each category name
    (e.g. "Cross Site Scripting") to a list of findings. Categories with an
    empty list mean the module ran and found nothing.
    """
    rows = []
    for category, items in report.get(section, {}).items():
        for item in items:
            rows.append({
                "category": category,
                "level": LEVELS.get(item.get("level"), str(item.get("level"))),
                "method": item.get("method", ""),
                "path": item.get("path", ""),
                "parameter": item.get("parameter", "") or "-",
                "info": " ".join(str(item.get("info", "")).split())[:110],
                "module": item.get("module", ""),
            })
    order = {name: i for i, name in enumerate(reversed(list(LEVELS.values())))}
    rows.sort(key=lambda r: (order.get(r["level"], 99), r["category"], r["path"]))
    return rows


def key(row):
    """What makes two findings 'the same' across scans: type, place, input."""
    return (row["category"], row["method"], row["path"], row["parameter"])


def print_details(name, report):
    infos = report.get("infos", {})
    print(f"== {name}")
    for field in ("target", "version", "date", "scope", "auth", "crawled_pages_nbr"):
        if field in infos:
            value = infos[field]
            if isinstance(value, dict):  # auth details: never print a password
                value = {k: v for k, v in value.items() if "password" not in k.lower()}
            print(f"   {field}: {value}")
    print()


def print_table(rows, markdown):
    if not rows:
        print("   (no findings)\n")
        return
    if markdown:
        print("| # | Severity | Type | Method | Path | Parameter |")
        print("|---|---|---|---|---|---|")
        for i, r in enumerate(rows, 1):
            print(f"| {i} | {r['level']} | {r['category']} | {r['method']} | "
                  f"`{r['path']}` | `{r['parameter']}` |")
    else:
        for i, r in enumerate(rows, 1):
            print(f"{i:>3}. [{r['level']:<8}] {r['category']:<35} "
                  f"{r['method']:<5} {r['path']}  param={r['parameter']}")
            if r["info"]:
                print(f"        {r['info']}")
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("reports", nargs="+", help="one or two Wapiti JSON reports")
    parser.add_argument("--markdown", action="store_true", help="print Markdown tables")
    args = parser.parse_args()
    if len(args.reports) > 2:
        sys.exit("Give one or two reports.")

    all_rows = {}
    for path in args.reports:
        report = load(path)
        name = Path(path).stem
        rows = findings(report)
        all_rows[name] = rows
        print_details(name, report)
        counts = Counter(r["category"] for r in rows)
        print(f"   {len(rows)} findings: " +
              (", ".join(f"{c} x{n}" for c, n in counts.most_common()) or "none"))
        print()
        print_table(rows, args.markdown)
        anomalies = findings(report, "anomalies")
        if anomalies:
            print(f"   Anomalies (server errors / timeouts, not confirmed bugs): {len(anomalies)}")
            print_table(anomalies, args.markdown)

    if len(all_rows) == 2:
        (a_name, a_rows), (b_name, b_rows) = all_rows.items()
        a_keys, b_keys = {key(r) for r in a_rows}, {key(r) for r in b_rows}
        print(f"== Compare: {a_name} vs {b_name}")
        print(f"   in both: {len(a_keys & b_keys)}")
        for label, only in ((f"only in {a_name}", a_keys - b_keys),
                            (f"only in {b_name}", b_keys - a_keys)):
            print(f"   {label}: {len(only)}")
            for k in sorted(only):
                print(f"      {k[0]}: {k[1]} {k[2]} param={k[3]}")
        print()


if __name__ == "__main__":
    main()

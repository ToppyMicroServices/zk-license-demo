"""Print a reviewable status patch for named issues already in the Git snapshot."""

import argparse
import difflib
import json
from pathlib import Path
import sys

SNAPSHOT = ".beads/issues.jsonl"
ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"status", "closed_at", "close_reason", "updated_at", "notes"}


def records(lines):
    result = {}
    for line in lines:
        issue = json.loads(line)
        identifier = issue.get("id") if isinstance(issue, dict) else None
        if not isinstance(identifier, str) or not identifier or identifier in result:
            raise ValueError("Missing or duplicate issue ID")
        result[identifier] = (line, issue)
    return result


def status_patch(snapshot, exported, identifiers):
    """Keep order, unrelated fields and all unselected public entries intact."""
    old = records(snapshot.splitlines(keepends=True))
    new = records(exported)
    chosen = set(identifiers)
    if not chosen or not chosen <= old.keys() or not chosen <= new.keys():
        raise ValueError("Select IDs present in both snapshots")
    result = []
    for key, (line, previous) in old.items():
        if key in chosen:
            current = new[key][1]
            if not isinstance(current.get("status"), str) or not current["status"]:
                raise ValueError("Missing status")
            if any(not isinstance(current[k], str) for k in FIELDS & current.keys()):
                raise ValueError("Invalid status fields")
            def other_fields(row):
                return json.dumps({k: v for k, v in row.items() if k not in FIELDS}, sort_keys=True)

            if other_fields(previous) != other_fields(current):
                raise ValueError("Unexpected change outside status fields")
            if current != previous:
                line = json.dumps(current, ensure_ascii=False, separators=(",", ":")) + "\n"
        result.append(line)
    return "".join(difflib.unified_diff(
        snapshot.splitlines(keepends=True), result,
        fromfile="a/" + SNAPSHOT, tofile="b/" + SNAPSHOT,
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ids", nargs="+")
    args = parser.parse_args()
    try:
        patch = status_patch((ROOT / SNAPSHOT).read_text(encoding="utf-8"), sys.stdin, args.ids)
    except (ValueError, OSError):
        parser.error("Review the input and selected IDs. No patch was produced.")
    sys.stdout.buffer.write(patch.encode("utf-8"))


if __name__ == "__main__":
    main()

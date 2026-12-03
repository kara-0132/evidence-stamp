"""CLI wrapper for the evidence stamp operation."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", required=True)
    parser.add_argument("--note", default="")
    parser.add_argument("--tsa-url", default="")
    args = parser.parse_args()
    from evidence_stamp.stamp import stamp_file
    try:
        result = stamp_file(args.path, note=args.note, tsa_url=args.tsa_url or None)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc), "exit_code": 2}, ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())

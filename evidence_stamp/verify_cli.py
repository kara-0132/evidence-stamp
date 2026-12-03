from __future__ import annotations

import sys
from pathlib import Path


def main() -> int:
    import json
    from evidence_stamp.verify import verify_evidence

    if len(sys.argv) != 2:
        print("Usage: evidence-stamp-verify <evidence-file>")
        return 2
    result, exit_code = verify_evidence(sys.argv[1])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

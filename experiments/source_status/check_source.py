import json
from pathlib import Path
import runpy
import sys


def main():
    source = runpy.run_path(str(Path(sys.argv[1]).resolve()))
    request = json.load(sys.stdin)
    checks = {
        kind: source[kind + "_decision"](
            data["expected"], data["observation"], request["ledgerTimestamp"]
        )
        for kind, data in request["facts"].items()
    }
    print(json.dumps({
        kind: {"eligibleToSign": accepted, "reason": reason}
        for kind, (accepted, reason) in checks.items()
    }))


if __name__ == "__main__":
    main()

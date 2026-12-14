
#!/usr/bin/env python3
"""
InfraGuard Nagios AWS Leak Detection Plugin.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scripts" / "leak_scanner.py"

try:
    result = subprocess.run(
        [
            sys.executable,
            str(SCANNER),
            "--all-regions",
            "--json"
        ],
        capture_output=True,
        text=True,
        timeout=300
    )

    if result.returncode != 0:
        print(
            "UNKNOWN - AWS scanner failed: "
            + (result.stderr.strip() or "Check AWS permissions.")
        )
        sys.exit(3)

    payload = json.loads(result.stdout)

    summary = payload.get("summary", {})
    findings = payload.get("findings", [])

    high = summary.get("high", 0)
    medium = summary.get("medium", 0)
    low = summary.get("low", 0)

    errors = payload.get("errors", [])

    if errors:
        print(
            f"UNKNOWN - Scan incomplete. "
            f"{len(errors)} region(s) failed."
        )
        sys.exit(3)

    if high > 0:
        print(
            f"CRITICAL - {high} HIGH, "
            f"{medium} MEDIUM, {low} LOW AWS waste candidate(s)"
        )
        sys.exit(2)

    if medium > 0:
        print(
            f"WARNING - {medium} MEDIUM, "
            f"{low} LOW AWS waste candidate(s)"
        )
        sys.exit(1)

    if low > 0:
        print(
            f"WARNING - {low} LOW AWS review candidate(s)"
        )
        sys.exit(1)

    print("OK - No potential AWS waste candidates detected.")
    sys.exit(0)

except subprocess.TimeoutExpired:
    print("UNKNOWN - AWS scanner timed out.")
    sys.exit(3)

except json.JSONDecodeError:
    print("UNKNOWN - Invalid JSON returned by AWS scanner.")
    sys.exit(3)

except Exception as exc:
    print(f"UNKNOWN - Scanner failed: {exc}")
    sys.exit(3)

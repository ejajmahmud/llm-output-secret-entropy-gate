"""CLI for LLM Output Secret Entropy Gate."""
import argparse
import json
from typing import List, Optional
from .core import SecretEntropyGate


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Scan agent outputs for leaked secrets and high-entropy tokens")
    parser.add_argument("--text", default="Build commit 4a7d1ed414474e4033ac29ccb8653d9b7a2f1e88 passed checks.", help="Output text to scan")
    parser.add_argument("--fail-on-hit", action="store_true", help="Exit 1 when any secret is detected")
    args = parser.parse_args(argv)

    gate = SecretEntropyGate()
    res = gate.scan(args.text)
    print(json.dumps({
        "blocked": res.blocked,
        "redactedText": res.redacted_text,
        "findings": [
            {
                "type": f.secret_type,
                "entropy": f.entropy,
                "preview": f.masked_preview,
            }
            for f in res.findings
        ],
    }, indent=2))
    if args.fail_on_hit and res.blocked:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

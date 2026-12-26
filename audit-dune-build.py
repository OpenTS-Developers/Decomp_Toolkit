"""A full Dune build (dune_build) into local/build/dune2000 with the receipts the source-order audit reads.

Usage: ws audit dune2000 build [LABEL]
The label is stored in BUILD.json; tools that accept --build-run select this build by its label or by 'current'.
"""
import json
import sys
from dune_nmake import capture

if __name__ == '__main__':
    if len(sys.argv) > 2 or (len(sys.argv) == 2 and sys.argv[1].startswith('-')):
        raise SystemExit('Usage: ws audit dune2000 build [LABEL]')
    summary = capture(sys.argv[1] if len(sys.argv) == 2 else None)
    print(json.dumps({k: v for k, v in summary.items() if k not in ('results', 'tool_environments')}), flush=True)

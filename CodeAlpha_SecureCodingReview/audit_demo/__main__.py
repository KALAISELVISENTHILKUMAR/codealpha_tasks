"""Allow running via `python -m audit_demo`."""

import sys

from audit_demo.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

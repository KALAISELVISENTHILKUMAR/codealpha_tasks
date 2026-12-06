"""One-command launcher for CodeAlpha Secure Coding Review.

Usage:
    python run.py                Run full showcase (scan + demos + tests + HTML report)
    python run.py scan <path>    Scan a Python file or folder
    python run.py demo           Run safe in-memory defensive demos
    python run.py test           Run all unit tests
    python run.py report --open  Generate and open HTML dashboard
    python run.py -i             Interactive menu for live presentations
"""

import sys

from audit_demo.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

"""Enable `python3 -m triage_agent` execution."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())

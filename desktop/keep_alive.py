#!/usr/bin/env python3
"""
CyberSentinel keep-alive.

Starts app.py and, if it ever dies without being closed normally (a crash or
someone killing it), starts it again after 5 seconds. Closing the window
normally (the X button) ends both - that is the user's choice.

    python keep_alive.py
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

APP = Path(__file__).resolve().parent / "app.py"


def main() -> int:
    while True:
        code = subprocess.call([sys.executable, str(APP)])
        if code == 0:
            return 0          # closed normally by the user
        print(f"CyberSentinel exited with {code} - restarting in 5 seconds...")
        time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())

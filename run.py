"""
run.py - Entry point for SENTINEL AI.
Launches the Streamlit dashboard.
"""

import subprocess
import sys
from pathlib import Path


def main():
    app_path = Path(__file__).resolve().parent / "src" / "app.py"
    if not app_path.exists():
        print(f"ERROR: {app_path} not found.")
        sys.exit(1)

    print("🛡️  Starting SENTINEL AI dashboard...")
    subprocess.run([sys.executable, "-m", "streamlit", "run", str(app_path)])


if __name__ == "__main__":
    main()
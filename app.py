from pathlib import Path
import subprocess
import sys


def main() -> None:
    dashboard_file = Path(__file__).resolve().parent / "dashboard" / "main_dashboard.py"
    cmd = [sys.executable, "-m", "streamlit", "run", str(dashboard_file)]
    subprocess.run(cmd, check=False)


if __name__ == "__main__":
    main()
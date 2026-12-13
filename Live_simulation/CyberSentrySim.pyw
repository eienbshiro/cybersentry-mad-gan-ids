"""Entry point of the CyberSentry Live Simulation desktop app (.pyw = no console window)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cybersentry_sim.gui import main  # noqa: E402

if __name__ == "__main__":
    main()

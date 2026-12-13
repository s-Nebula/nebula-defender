"""Punto de entrada del .exe de Windows (PyInstaller)."""

import sys

from nebula_defender.cli import main

if __name__ == "__main__":
    sys.exit(main())

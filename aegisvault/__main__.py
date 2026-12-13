"""Allow execution via `python -m aegisvault`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

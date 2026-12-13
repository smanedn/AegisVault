#!/usr/bin/env bash
set -euo pipefail
restic backup /srv/app /etc
restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
restic check

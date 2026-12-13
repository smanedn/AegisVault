#!/usr/bin/env bash
rsync -av --delete /srv/shares/ rsync://backup-nas.internal/shares

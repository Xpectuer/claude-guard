#!/bin/bash -p
# The build substitutes one literal action per entry point.
[[ $# == 0 && $EUID == 0 ]] || exit 64
exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME=/var/root LC_ALL=C \
  /bin/bash -p '/Library/Application Support/ClaudeGuardMVP/helper/session.sh' ACTION "${SUDO_UID:-}"

#!/bin/bash
# Ordinary user only. Never installs a daemon.
set -eu
test "$#" -eq 4 && test "$(id -u)" != 0
client=$1
service=$2
op=$3
parent=$4
id=$(uuidgen)
mkdir -m 700 "$parent/$id"
p="$parent/$id"
printf '%s\n' "$id" > "$p/request.uuid"
printf '%s\n' "$client" "$service" "$op" > "$p/input"
date -u '+%FT%TZ' > "$p/start.utc"
rc=0
"$client" "$id" "$service" "$op" > "$p/client.stdout" 2> "$p/client.stderr" || rc=$?
printf '%s\n' "$rc" > "$p/client.exit"
date -u '+%FT%TZ' > "$p/end.utc"
case $rc in
  0) result=observed ;;
  77) result=authorization-denied ;;
  70) result=transport-failed ;;
  72) result=peer-identity-check-failed ;;
  71) result=invalid-reply ;;
  *) result=other-error ;;
esac
printf '%s\n' "$result" > "$p/classification"
printf '%s %s %s\n' "$p" "$rc" "$result"
exit "$rc"

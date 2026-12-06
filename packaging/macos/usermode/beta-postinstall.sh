#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ "$3" = / && "$(id -u)" = 0 ]]
pin=/private/var/db/com.claudeguard.usermode-beta.cdhash
expected='@CDHASH@'
app='/Applications/Claude Guard.app'
# The expected hash is sealed into the approved installer, not discovered at install time.
codesign --verify --deep --strict -R "=cdhash H\"$expected\" and identifier \"com.team.claude-guard\"" "$app"
[[ ! -L "$pin" && ( ! -e "$pin" || -f "$pin" ) ]]
tmp=$(mktemp "${pin}.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
printf '%s\n' "$expected" > "$tmp"
chown root:wheel "$tmp"
chmod -N "$tmp"
chmod 0644 "$tmp"
/usr/bin/perl -MIO::Handle -e 'open(my $f, "+<", $ARGV[0]) or die $!; $f->sync or die $!' "$tmp"
mv -f "$tmp" "$pin"
/usr/bin/perl -MIO::Handle -e 'open(my $d, "<", $ARGV[0]) or die $!; $d->sync or die $!' "${pin%/*}"

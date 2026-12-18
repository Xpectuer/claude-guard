#!/bin/bash
# Only a temporary launcher copy and synthetic executables run in this test.
set -eu
umask 077
source_dir="$(CDPATH= cd "$(dirname "$0")/../cli" && pwd -P)"
root="$(mktemp -d /tmp/Diagnostics40Launcher.XXXXXXXX)"
trap 'rm -rf "$root"' EXIT
bin="$root/local cli"
home="$root/home"
target="$root/导出 目录"
resources="$root/app/Contents/Resources/cli"
mkdir -p "$bin" "$home" "$target" "$resources"
launcher="$bin/claude-guard-mvp"
cp "$source_dir/claude-guard-mvp" "$launcher"
cd "$root"
cat > "$resources/guard-cli" <<'STUB'
#!/bin/bash
touch fallback
exit 99
STUB
chmod 700 "$resources/guard-cli"
cat > "$bin/guard-cli" <<'STUB'
#!/bin/bash
printf '%s\0' "$@" >> invoked
printf 'fixture %s\n' "$CODE" >&2
if [[ $CODE != 1 ]]; then printf '%s/file.txt\n' "$TARGET"; fi
exit "$CODE"
STUB
chmod 700 "$bin/guard-cli"

count=0
check() {
  local mode=$1 code=$2 actual trace_status
  shift 2
  count=$((count + 1))
  printf 'case %02d %s rc=%s ' "$count" "$mode" "$code"
  printf '<%s> ' "$@"
  printf '\n'
  : > expected
  if [[ $mode == pass ]]; then
    printf '%s\0' --mvp-cli "$@" > argv
    printf 'fixture %s\n' "$code" > diagnostic
    if [[ $code != 1 ]]; then printf '%s/file.txt\n' "$target" > expected; fi
  fi
  # A configured fallback would execute the tripwire. Trace a second run
  # without MVP_APP to catch even construction of the default resource path.
  rm -f invoked
  actual=0
  env -i PATH=/usr/bin:/bin HOME="$home" MVP_APP="$root/app" CODE="$code" TARGET="$target" \
    "$launcher" "$@" > out 2> err || actual=$?
  [[ $actual == "$code" && ! -e fallback ]]
  cmp expected out
  if [[ $mode == pass ]]; then
    cmp argv invoked
    cmp diagnostic err
  else
    [[ ! -e invoked && -s err ]]
  fi
  rm -f invoked
  trace_status=0
  env -i PATH=/usr/bin:/bin HOME="$home" CODE="$code" TARGET="$target" \
    /bin/bash -x "$launcher" "$@" > out 2> trace || trace_status=$?
  [[ $trace_status == "$code" ]]
  cmp expected out
  grep -q 'export_requested' trace
  if grep -E 'Downloads|Contents/Resources|MVP_APP' trace; then exit 1; fi
  if [[ $mode == pass ]]; then cmp argv invoked; else [[ ! -e invoked ]]; fi
}

for code in 0 2 1; do
  check pass "$code" --export-logs
  check pass "$code" --export-logs --output "$target"
done
check reject 1 --output
check reject 1 --json --json --output="$target"
check reject 1 --output "$target" --export-logs
check reject 1 --export-logs=yes
check reject 1 placeholder --export-logs=yes
check reject 1 placeholder --export-logs
check reject 1 --json --export-logs
check reject 1 --export-logs --json
check reject 1 --export-logs --export-logs
check reject 1 --export-logs --output
check reject 1 --export-logs --output="$target"
check reject 1 --export-logs --output ''
check reject 1 --export-logs --output relative
check reject 1 --export-logs --output --json
check reject 1 --export-logs --output "$target" --json
check reject 1 --export-logs --output "$target" --output "$target"
for state in nonexecutable missing symlink directory; do
  case "$state" in
    nonexecutable) chmod 600 "$bin/guard-cli" ;;
    missing) rm "$bin/guard-cli" ;;
    symlink) ln -s "$resources/guard-cli" "$bin/guard-cli" ;;
    directory) rm "$bin/guard-cli"; mkdir "$bin/guard-cli" ;;
  esac
  check "$state" 1 --export-logs
  check "$state" 1 --export-logs --output "$target"
  check "$state" 1 placeholder --export-logs
done
printf 'PASS %d cases, each with configured fallback and default-path trace\n' "$count"

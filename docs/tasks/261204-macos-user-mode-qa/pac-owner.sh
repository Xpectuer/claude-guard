#!/bin/bash
# 从已校验的 Dev 附件解包目录运行。参数见 OWNER-CHECKLIST.md。
set -eu
set -o pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[ "$#" = 3 ] || die '用法：bash pac-owner.sh R1|R2|R3|verify-reset 服务UUID 外部证据目录'
case_id=$1
service=$2
e=$3
[[ "$service" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || die '须指定现场服务 UUID'
[ -n "${SSH_CONNECTION:-}" ] && [[ "$(sysctl -n hw.model)" = VirtualMac* ]] || die '仅限 VirtualBuddy guest 的 SSH 会话'
[ "$(id -u)" != 0 ] || die '须用普通测试账户'
case "$e" in /*) ;; *) die '证据目录须为绝对路径' ;; esac
[ -d "$(dirname "$e")" ] && [ "$(stat -f %d "$(dirname "$e")")" != "$(stat -f %d "$HOME")" ] || die '证据父目录须在独立挂载卷'
R="$HOME/Library/Application Support/ClaudeGuard/PAC-Recovery"
P="$R/pending.json"
shasum -a 256 -c SHA256SUMS
./pac-fixture list | awk -v id="$service" 'NF == 2 && $2 == "Guard-QA" {n++; if($1==id) hit++} END {exit !(n==1 && hit==1)}' || die '无唯一匹配的 Guard-QA UUID'
read -r -p '填机主交接的本副本根卷 UUID：' expected_disk
actual_disk=$(diskutil info -plist / | plutil -extract VolumeUUID raw -o - -)
[ "$expected_disk" = "$actual_disk" ] || die '本副本系统卷不匹配'
if [ "$case_id" = verify-reset ]; then
    [ "$(cat "$e/service.txt")" = "$service" ] || die '服务 UUID 与证据不同'
    r=$(mktemp -d "$e/reset-XXXXXX")
    printf '%s\n' "$SSH_CONNECTION" > "$r/ssh.txt"
    printf '%s\n' "$actual_disk" > "$r/volume.txt"
    read -r -p '核对后填复原核验副本名及其母本：' reset_info
    [ -n "$reset_info" ] || die '缺少复原副本交接信息'
    printf '%s\n' "$reset_info" > "$r/copy.txt"
    ./pac-fixture none > "$r/none.txt"
    ./pac-fixture read "$service" > "$r/restored.plist"
    ./pac-fixture compare "$e/original.plist" "$r/restored.plist"
    scutil --proxy > "$r/effective.txt"
    cmp "$e/original-effective.txt" "$r/effective.txt"
    echo "已在同一关机母本的新干净副本读回原值：$r"
    exit 0
fi
case "$case_id" in R1) mode=none ;; R2) mode=missing ;; R3) mode=off ;; *) die '用例参数无效' ;; esac
[ "$(dsmemberutil checkmembership -U "$(id -un)" -G admin)" = 'user is not a member of the group' ] || die 'R1/R2/R3 须原生普通账户'
if [ "$mode" != none ]; then
    p0="$(dirname "$e")/P0-standard"
    [ "$(cat "$p0/ordinary.pass")" = standard-write-verified ] &&
        [ "$(cat "$p0/role.txt")" = standard ] &&
        [ "$(cat "$p0/service.txt")" = "$service" ] &&
        [ "$(cat "$p0/uid.txt")" = "$(id -u)" ] || die '缺本 guest 原生普通账户 P0 可写凭据'
    [ "$(sw_vers)" = "$(cat "$p0/macos.txt")" ] || die '系统构建变化'
    ./pac-fixture read "$service" | cmp - "$p0/original.plist" || die 'P0 原值未复原'
fi
mkdir -m 700 "$e"   # 已有证据目录即停止
exec > >(tee -a "$e/commands.stdout") 2> >(tee -a "$e/stderr.log" >&2)
on_exit() {
    status=$?
    trap - EXIT
    set +e
    printf '%s\n' "$status" > "$e/sequence.exit"
    date -u > "$e/end.txt"
    if [ "$status" != 0 ]; then
        ./pac-fixture read "$service" > "$e/failure.plist"
        scutil --proxy > "$e/failure-effective.txt"
    fi
    if [ -e "$P" ] || [ -L "$P" ]; then
        stat -f '%N uid=%u mode=%Lp links=%l type=%HT inode=%i' "$R" "$P" > "$e/end-metadata.txt"
        if [ -f "$e/fixture-started" ] && [ -f "$P" ] && [ ! -L "$P" ] &&
           [ "$(stat -f '%u:%Lp:%l' "$P")" = "$(id -u):600:1" ] &&
           [ "$(plutil -extract serviceID raw -o - "$P")" = "$service" ]; then
            cp "$P" "$e/end-pending.json"
        fi
    fi
    exit "$status"
}
trap on_exit EXIT
set -x
printf '%s\n' "$service" > "$e/service.txt"
printf '%s\n' "$case_id" > "$e/case.txt"
date -u > "$e/start.txt"
printf '%s\n' "$actual_disk" > "$e/volume.txt"
printf '%s\n' "$SSH_CONNECTION" > "$e/ssh.txt"
read -r -p '记录本轮关机母本、副本名、盘标识及执行授权时段：' copy_info
[ -n "$copy_info" ] || die '缺少副本交接信息'
printf '%s\n' "$copy_info" > "$e/copy.txt"
sw_vers > "$e/macos.txt"
shasum -a 256 guard-pac-recover pac-fixture ../pac-recovery-qa-arm64-194.zip > "$e/candidate.sha256"
./pac-fixture list > "$e/services.txt"
./pac-fixture read "$service" > "$e/original.plist"  # 只接受 Guard-QA 和指定 UUID
scutil --proxy > "$e/original-effective.txt"
./pac-fixture none
[ ! -e "$R" ] && [ ! -L "$R" ] || die '候选安装目录已存在，保留现场'
parent=$(dirname "$R")
mkdir -p "$parent"
[ "$(cd "$parent" && pwd -P)" = "$parent" ] || die '路径含链接，停止'
mkdir -m 700 "$R"
install -m 700 ./guard-pac-recover "$R/guard-pac-recover"
cmp ./guard-pac-recover "$R/guard-pac-recover"
./pac-fixture none
if [ "$mode" != none ]; then
    date -u > "$e/fixture-started"
    ./pac-fixture "$mode" "$service" > "$e/before.plist"
    ./pac-fixture read "$service" > "$e/installed.plist"
    for attempt in {1..10}; do
        scutil --proxy > "$e/installed-effective.txt"
        grep -Fq "$(plutil -extract ProxyAutoConfigURLString raw -o - "$e/installed.plist")" "$e/installed-effective.txt" && break
        sleep 1
    done
    [ ! -L "$P" ] && [ -f "$P" ] || die 'pending 类型异常'
    [ "$(stat -f '%u:%Lp:%l' "$P")" = "$(id -u):600:1" ] || die 'pending UID、权限或链接数异常'
    [ "$(stat -f '%u:%Lp' "$R")" = "$(id -u):700" ] || die '目录 UID 或权限异常'
    stat -f '%N uid=%u mode=%Lp links=%l type=%HT inode=%i' "$R" "$P" > "$e/metadata.txt"
    cp "$P" "$e/pending.json"
    tx=$(plutil -extract transactionID raw -o - "$P")
    [[ "$tx" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || die '事务 UUID 异常'
    url="http://127.0.0.1:18786/proxy.pac?tx=$tx"
    [ "$(plutil -extract serviceID raw -o - "$P")" = "$service" ] &&
        [ "$(plutil -extract installed.url raw -o - "$P")" = "$url" ] &&
        [ "$(plutil -extract ProxyAutoConfigURLString raw -o - "$e/installed.plist")" = "$url" ] || die '服务或事务不匹配'
    grep -Fq "$url" "$e/installed-effective.txt" || die '活动服务未采用本轮 URL，保留现场'
    ./pac-fixture read "$service" > "$e/pre-call.plist"
    ./pac-fixture compare "$e/installed.plist" "$e/pre-call.plist"
    cmp "$P" "$e/pending.json" || die '记录被外部改写'
else
    ./pac-fixture none
fi
rc=0
if [ "$mode" = none ]; then
    /usr/bin/perl ../pac-bounded.pl 30 "$e" "$R/guard-pac-recover" > "$e/product.stdout" 2> "$e/product.stderr" || rc=$?
else
    "$R/guard-pac-recover" > "$e/product.stdout" 2> "$e/product.stderr" || rc=$?
fi
printf '%s\n' "$rc" > "$e/product.exit"
./pac-fixture read "$service" > "$e/after.plist"
scutil --proxy > "$e/after-effective.txt"
if [ "$mode" = none ]; then
    [ "$(cat "$e/completion.txt")" = exited ] || die '恢复 none 超时或中断，保留现场'
fi
[ "$rc" = 0 ] || die '候选退出非零，保留证据'
if [ "$mode" = none ]; then
    ./pac-fixture none
    grep -Fq '无待恢复记录' "$e/product.stdout"
    ./pac-fixture compare "$e/original.plist" "$e/after.plist"
    cmp "$e/original-effective.txt" "$e/after-effective.txt"
else
    grep -Fq '原服务的 PAC 设置已恢复并读回' "$e/product.stdout"
    ./pac-fixture compare "$e/before.plist" "$e/after.plist"
fi
echo '请按检查表核对外部证据，完成后方可还原。'

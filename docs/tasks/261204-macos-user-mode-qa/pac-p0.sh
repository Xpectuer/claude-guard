#!/bin/bash
# 现场 P0，一轮最多发起一次标记写入。每次从关机母本的独立 Duplicate 副本开始。
set -eu
set -o pipefail
umask 077
stop() { echo "$*" >&2; exit 1; }
[ "$#" = 3 ] || stop '用法：bash ../pac-p0.sh standard|admin 服务UUID 新外部证据目录'
role=$1; s=$2; e=$3
f=/Users/Shared/Guard-QA-194/dev/pac-fixture
[ -t 0 ] && [ -n "${SSH_CONNECTION:-}" ] && [ "$(pwd -P)" = /Users/Shared/Guard-QA-194/dev ] || stop '须从 guest Remote Login 的 SSH 会话的预置目录执行'
case "$(sysctl -n hw.model)" in VirtualMac*) ;; *) stop '仅允许 Apple Silicon macOS guest' ;; esac
[[ "$s" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] || stop 'UUID 格式错误'
case "$e" in /*) ;; *) stop '填写外部卷绝对路径' ;; esac
[ "$(stat -f %d "$(dirname "$e")")" != "$(stat -f %d "$HOME")" ] || stop '证据须在副本外'
unique() {
    "$f" list > "$1"
    awk -v id="$s" 'NF == 2 && $2 == "Guard-QA" {n++; if($1==id) hit++} END {exit !(n==1 && hit==1)}' "$1" || stop '名字或 UUID 不唯一/不匹配'
}
mkdir -m 700 "$e"
unique "$e/services.txt"
uid=$(id -u)
[ "$uid" != 0 ] && [ "$uid" = "$(id -ru)" ] || stop '须原生非 root SSH 登录'
id > "$e/identity.txt"
printf '%s\n' "$SSH_CONNECTION" > "$e/ssh.txt"
dscl . -read "/Users/$(id -un)" UniqueID > "$e/local-account.txt"
[ "$(awk '{print $2}' "$e/local-account.txt")" = "$uid" ] || stop '缺本地账户证据'
member=$(dsmemberutil checkmembership -U "$(id -un)" -G admin)
printf '%s\n' "$member" > "$e/admin-group.txt"
case "$role:$member" in
    'standard:user is not a member of the group'|'admin:user is a member of the group') ;;
    *) stop '角色与管理员组成员身份不符或未能核实' ;;
esac
printf '%s\n' "$uid" > "$e/uid.txt"
printf '%s\n' "$role" > "$e/role.txt"
printf '%s\n' "$s" > "$e/service.txt"
diskutil info -plist / > "$e/disk.plist"
plutil -extract VolumeUUID raw -o "$e/volume.txt" "$e/disk.plist"
read -r -p '填机主交接的本副本根卷 UUID：' expected_disk
[ "$(cat "$e/volume.txt")" = "$expected_disk" ] || stop '本副本系统卷不匹配'
date -u > "$e/start.txt"
sw_vers > "$e/macos.txt"
shasum -a 256 "$f" > "$e/fixture.sha256"
"$f" none > "$e/none.txt"
"$f" read "$s" > "$e/original.plist"
scutil --proxy > "$e/original-effective.txt"
read -r -p '记录关机母本名、副本名、持久盘标识、SSH 入口：' point
[ -n "$point" ] || stop '缺副本交接信息'
printf '%s\n' "$point" > "$e/point.txt"
if [ "$role" = standard ]; then
    tx=$(uuidgen | tr '[:upper:]' '[:lower:]')
else
    read -r -p '从普通轮 marker.txt 原样复制完整 URL：' previous
    tx=${previous#http://127.0.0.1:18786/proxy.pac?tx=}
fi
[[ "$tx" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || stop '事务无效'
url="http://127.0.0.1:18786/proxy.pac?tx=$tx"
if [ "$role" = admin ]; then [ "$previous" = "$url" ] || stop '标记不一致'; fi
printf '%s\n' "$url" > "$e/marker.txt"
if plutil -extract ProxyAutoConfigURLString raw -o - "$e/original.plist" > "$e/old-url.txt" 2>/dev/null; then
    [ "$(cat "$e/old-url.txt")" != "$url" ] || stop '基线已有本标记'
fi
printf '%s\n' "/usr/sbin/networksetup -setautoproxyurl Guard-QA $url" > "$e/command.txt"
cat "$e/command.txt"
read -r -p '确认本轮独立授权、正确副本、机主正观察 VirtualBuddy 窗口，输入 P0：' confirmation
[ "$confirmation" = P0 ] || stop '未执行'
unique "$e/pre-services.txt"
"$f" read "$s" > "$e/pre.plist"
cmp "$e/pre.plist" "$e/original.plist" || stop '基线变化'
"$f" none
code=0
/usr/sbin/networksetup -setautoproxyurl Guard-QA "$url" > "$e/stdout" 2> "$e/stderr" || code=$?
printf '%s\n' "$code" > "$e/exit.txt"
# 仅收证：取消弹框后也不再发出任何网络写入。
if ! "$f" read "$s" > "$e/after.plist" 2> "$e/read-error.txt"; then echo '读回失败，阻塞' >&2; fi
scutil --proxy > "$e/after-effective.txt" || true
date -u > "$e/end.txt"
read -r -p '机主窗口看到授权框并取消=yes，机主全程确认无框=no，无窗口/断线/无法确认=unknown：' ui
case "$ui" in yes|no|unknown) ;; *) ui=unknown ;; esac
printf '%s\n' "$ui" > "$e/ui.txt"
cat "$e/stdout" "$e/stderr"
echo '本轮结束。仅做证据保全、保留副本及新干净副本的只读核验。'

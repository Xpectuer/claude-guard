# Appends to the rendered install guard. Product Resources contains this
# companion, but the package never installs it into the app or the system.
app_identity() {
    local outer runner
    outer=$(/usr/bin/stat -f '%d:%i' "$1") || return 1
    runner=$(/usr/bin/stat -f '%d:%i' "$1/Contents/MacOS/user-connect") || return 1
    printf '%s:%s\n' "$outer" "$runner"
}

check_idle_at() {
    "$1/Contents/MacOS/user-connect" --verify-system-idle-for-uninstall "$2"
}

receipt_identity() {
    /usr/sbin/pkgutil --volume / --pkg-info-plist "$RECEIPT"
}

remove_verified_app() (
    identity="$1"
    read_receipts
    check_legacy
    if ! has_receipt "$RECEIPT" || ! verify_installed ||
       [[ "$(app_identity "$APP")" != "$identity" ]] ||
       ! check_idle_at "$APP" "$identity"; then
        stop 74 'installed identity or session state changed before removal'
    fi
    receipt_before=$(receipt_identity) || stop 74 'could not bind the installed receipt'
    stage=$(/usr/bin/mktemp -d '/Applications/.claude-guard-removal.XXXXXXXX') ||
        stop 74 'could not allocate verified app backup'
    /bin/chmod 0700 "$stage"
    moved="$stage/Claude Guard.app"
    # Until the receipt is forgotten, restore the exact verified app on any
    # failed check. Never overwrite a concurrently created path.
    # shellcheck disable=SC2329
    rollback() {
        local status=$?
        if [[ "$status" != 0 && "$(presence "$APP")" = absent &&
              "$(app_identity "$moved" 2>/dev/null)" = "$identity" ]] &&
           (read_receipts && has_receipt "$RECEIPT" && check_legacy &&
            [[ "$(receipt_identity)" = "$receipt_before" ]]); then
            if /bin/mv -n "$moved" "$(dirname "$APP")/" &&
               [[ "$(app_identity "$APP")" = "$identity" ]]; then
                printf '%s\n' '已恢复原位 app，收据仍保留。' >&2
            fi
        fi
        return "$status"
    }
    trap rollback EXIT
    trap 'exit 74' HUP INT TERM
    /bin/mv -n "$APP" "$stage/" || stop 74 'could not move the known app'
    if [[ "$(presence "$APP")" != absent || "$(app_identity "$moved")" != "$identity" ]] ||
       ! verify_payload "$moved" || ! check_idle_at "$moved" "$identity"; then
        stop 74 "app movement or final session check failed; inspect $stage"
    fi

    read_receipts
    check_legacy
    if ! has_receipt "$RECEIPT" || [[ "$(receipt_identity)" != "$receipt_before" ||
          "$(presence "$APP")" != absent || "$(app_identity "$moved")" != "$identity" ]]; then
        stop 74 "installation identity changed while moving app to $stage"
    fi
    /usr/sbin/pkgutil --volume / --forget "$RECEIPT" ||
        stop 74 "could not confirm receipt cleanup; inspect $stage"
    trap - EXIT HUP INT TERM
    read_receipts
    if has_receipt "$RECEIPT" || [[ "$(presence "$APP")" != absent ]]; then
        stop 74 "final uninstall readback failed; inspect $stage"
    fi
    printf 'user-mode app backup: %s\n' "$moved"
)

uninstall() {
    local action="${1:---check}" identity response
    case "$action" in
        --check|--remove) ;;
        *) printf 'Usage: %s [--check|--remove]\n' "$0" >&2; return 2 ;;
    esac
    [[ "$#" -le 1 && "$(/usr/bin/id -u)" = 0 ]] ||
        stop 74 'a system-wide readback requires administrator access'
    read_receipts
    check_legacy
    if ! has_receipt "$RECEIPT" || ! verify_installed; then
        stop 74 'standard app, edition, Developer ID and standalone receipt do not agree'
    fi
    check_duplicate_bundle
    identity=$(app_identity "$APP") || stop 74 'could not bind original app and verifier identities'
    check_idle_at "$APP" "$identity" ||
        stop 74 'user-mode sessions, listeners or locks still active or unverified'
    if [[ "$action" = --check ]]; then
        printf '%s\n' '独立 user-mode 载荷和收据已核对，受管会话已退出。'
        return 0
    fi
    [[ -t 0 ]] || stop 74 'explicit interactive removal confirmation required'
    printf '%s\n' '将移走标准位置的 user-mode app 并清理对应收据。凭据和隔离资料将保留。请输入 REMOVE 确认。'
    IFS= read -r response
    [[ "$response" = REMOVE ]] || return 2

    remove_verified_app "$identity"
}

uninstall "$@"

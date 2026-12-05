# Appends to the rendered install guard. Product Resources contains this
# companion, but the package never installs it into the app or the system.
uninstall() {
    local action="${1:---check}" stage="" runner response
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
    runner="$APP/Contents/MacOS/user-connect"
    "$runner" --verify-system-idle-for-uninstall ||
        stop 74 'user-mode sessions, listeners or locks still active or unverified'
    if [[ "$action" = --check ]]; then
        printf '%s\n' '独立 user-mode 载荷和收据已核对，受管会话已退出。'
        return 0
    fi
    [[ -t 0 ]] || stop 74 'explicit interactive removal confirmation required'
    printf '%s\n' '将移走标准位置的 user-mode app 并清理对应收据。凭据和隔离资料将保留。请输入 REMOVE 确认。'
    IFS= read -r response
    [[ "$response" = REMOVE ]] || return 2

    stage=$(/usr/bin/mktemp -d '/Applications/.claude-guard-removal.XXXXXXXX') ||
        stop 74 'could not allocate verified app backup'
    /bin/chmod 0700 "$stage"
    # Check again after the confirmation and retain a reversible move until
    # the package database confirms removal of this one receipt.
    read_receipts
    check_legacy
    verify_installed || stop 74 'installed identity changed before removal'
    /bin/mv -n "$APP" "$stage/Claude Guard.app" ||
        stop 74 'could not move the known app'

    if [[ "$(presence "$APP")" != absent ]] ||
        ! verify_payload "$stage/Claude Guard.app" ||
        ! "$stage/Claude Guard.app/Contents/MacOS/user-connect" --verify-system-idle-for-uninstall; then
        if [[ "$(presence "$APP")" = absent ]]; then
            /bin/mv -n "$stage/Claude Guard.app" "$APP" || :
        fi
        stop 74 "app movement or final session check failed; inspect $stage"
    fi

    # Re-read receipts before forgetting. A conflict created by another
    # installer is preserved with our backup for explicit recovery.
    read_receipts
    check_legacy
    has_receipt "$RECEIPT" || stop 74 "receipt changed while moving app to $stage"
    if ! /usr/sbin/pkgutil --volume / --forget "$RECEIPT"; then
        read_receipts
        if has_receipt "$RECEIPT" && [[ "$(presence "$APP")" = absent ]]; then
            /bin/mv -n "$stage/Claude Guard.app" "$APP" || :
        fi
        stop 74 "could not confirm receipt cleanup; inspect $stage"
    fi
    read_receipts
    if has_receipt "$RECEIPT" || [[ "$(presence "$APP")" != absent ]]; then
        stop 74 "final uninstall readback failed; inspect $stage"
    fi
    printf 'user-mode app backup: %s\n' "$stage/Claude Guard.app"
}

uninstall "$@"

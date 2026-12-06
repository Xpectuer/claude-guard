#!/bin/bash
# Shared by the rendered installer preflight and the user-mode removal workflow.
# The release build renders the Developer ID team identifier from its signing identity.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

TEAM_ID='@DEVELOPER_TEAM_ID@'
BUILD_NUMBER='@BUILD_NUMBER@'
APP='/Applications/Claude Guard.app'
BUNDLE_ID='com.team.claude-guard'
RECEIPT='com.claudeguard.pkg.usermode'
LEGACY_RECEIPT='com.claudeguard.pkg.core'
LEGACY_HINT='检测到旧版 Claude Guard 或其残留，安装已停止。此安装包不会停止、卸载或接管旧版。请先按《从旧版切换》备份凭据和设置，在你确认后运行旧版卸载，再重新安装。旧版可以从保留的原安装包和备份恢复。若无法确认已卸干净，请保留安装日志并停止。'
LEGACY_PATHS=(
    '/Library/LaunchDaemons/com.claudeguard.service.plist'
    '/Library/LaunchDaemons/com.team.claude-guard.plist'
    '/var/run/claude-guard.sock'
    '/Library/Application Support/ClaudeGuard/data/mihomo.state.json'
)
APP_FILES=(
    'Contents/Info.plist'
    'Contents/MacOS/claude-guard-ui'
    'Contents/MacOS/mihomo'
    'Contents/MacOS/user-connect'
    'Contents/Resources/ClaudeGuard.icns'
    'Contents/Resources/asset-sources.json'
    'Contents/Resources/build-manifest.json'
    'Contents/Resources/Mihomo-LICENSE.txt'
    'Contents/_CodeSignature/CodeResources'
)
APP_DIRS=(
    'Contents'
    'Contents/MacOS'
    'Contents/Resources'
    'Contents/_CodeSignature'
)

stop() {
    local status="$1" detail="$2" marker='CG_USERMODE_LEGACY_UNKNOWN'
    if [[ "$status" = 78 ]]; then marker='CG_USERMODE_LEGACY_PRESENT'; fi
    printf '%s: %s\n%s\n' "$marker" "$detail" "$LEGACY_HINT" >&2
    exit "$status"
}

# Distinguish an absent leaf from a traversal or filesystem error. stat on
# Darwin uses lstat by default, including for a dangling link.
presence() {
    local result
    if result=$(/usr/bin/stat -f '%HT' "$1" 2>&1); then
        printf '%s\n' "$result"
    elif [[ "$result" = *': No such file or directory' ]]; then
        printf '%s\n' 'absent'
    else
        stop 74 "cannot inspect $1"
    fi
}

plist() {
    /usr/bin/plutil -extract "$2" raw -o - "$1"
}

check_app_signature() {
    /usr/bin/codesign --verify --deep --strict \
        -R "=anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and identifier \"$BUNDLE_ID\"" \
        "$1"
}

check_member_signature() {
        /usr/bin/codesign --verify --strict \
            -R "=anchor apple generic and certificate leaf[subject.OU] = \"$TEAM_ID\" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" \
            "$1"
}

verify_payload() {
    local root="$1" actual expected nested file
    [[ "$(presence "$root")" = Directory ]] || return 1
    "${2:-check_app_signature}" "$root" || return 1
    [[ "$(plist "$root/Contents/Info.plist" CFBundleIdentifier)" = "$BUNDLE_ID" &&
       "$(plist "$root/Contents/Info.plist" CFBundleExecutable)" = claude-guard-ui &&
       "$(plist "$root/Contents/Info.plist" ClaudeGuardEdition)" = user-mode &&
       "$(plist "$root/Contents/Info.plist" ClaudeGuardEditionSchema)" = 1 &&
       "$(plist "$root/Contents/Info.plist" ClaudeGuardReceipt)" = "$RECEIPT" &&
       "$(plist "$root/Contents/Info.plist" ClaudeGuardDeveloperTeam)" = "$TEAM_ID" ]] || return 1
    expected=$(printf '%s\n' "${APP_FILES[@]}" | /usr/bin/sort)
    actual=$(cd -P "$root" && /usr/bin/find . ! -type d -print | /usr/bin/sed 's|^\./||' | /usr/bin/sort) || return 1
    [[ "$actual" = "$expected" ]] || return 1
    expected=$(printf '%s\n' "${APP_DIRS[@]}" | /usr/bin/sort)
    actual=$(cd -P "$root" && /usr/bin/find . -type d ! -name . -print | /usr/bin/sed 's|^\./||' | /usr/bin/sort) || return 1
    [[ "$actual" = "$expected" ]] || return 1
    for file in "${APP_FILES[@]}"; do
        [[ -f "$root/$file" && ! -L "$root/$file" ]] || return 1
    done
    # Applying the team requirement to each nested executable establishes its
    # publisher independently of the outer app's resource seal.
    for nested in user-connect mihomo; do
        check_member_signature "$root/Contents/MacOS/$nested" || return 1
    done
}

read_receipts() {
    [[ "$TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || stop 74 'release signing team not set'
    RECEIPTS=$(/usr/sbin/pkgutil --volume / --pkgs) || stop 74 'receipt database unreadable'
}

has_receipt() {
    /usr/bin/grep -Fxq -- "$1" <<< "$RECEIPTS"
}

check_legacy() {
    local path kind label status
    if has_receipt "$LEGACY_RECEIPT"; then stop 78 'legacy package receipt present'; fi
    for path in /Library '/Library/Application Support' /Library/LaunchDaemons \
        '/Library/Application Support/ClaudeGuard' '/Library/Application Support/ClaudeGuard/data'; do
        kind=$(presence "$path") || exit $?
        case "$kind" in
            Directory|absent) ;;
            *) stop 74 "ambiguous legacy ancestor: $path" ;;
        esac
    done
    for path in "${LEGACY_PATHS[@]}"; do
        kind=$(presence "$path") || exit $?
        case "$kind" in
            absent) ;;
            'Symbolic Link') stop 74 "ambiguous legacy path: $path" ;;
            *) stop 78 "legacy path: $path" ;;
        esac
    done
    for label in system/com.claudeguard.service system/com.team.claude-guard; do
        status=0
        /bin/launchctl print "$label" >/dev/null 2>&1 || status=$?
        case "$status" in
            113) ;;
            0) stop 78 "active legacy job: $label" ;;
            *) stop 74 "cannot determine launchd job: $label" ;;
        esac
    done
}

receipt_matches_app() {
    [[ "$1" = "$2" ]]
}

verify_installed() {
    local details inventory listed entry installed_version app_version install_location
    listed=()
    verify_payload "$APP" "${1:-check_app_signature}" || return 1
    details=$(/usr/sbin/pkgutil --volume / --pkg-info-plist "$RECEIPT") || return 1
    inventory=$(/usr/sbin/pkgutil --volume / --only-files --files "$RECEIPT") || return 1
    install_location=$(printf '%s' "$details" | plist - install-location) || return 1
    [[ "$(printf '%s' "$details" | plist - volume)" = / && "$install_location" =~ ^/?$ &&
       "$(printf '%s' "$details" | plist - pkgid)" = "$RECEIPT" ]] || return 1
    installed_version=$(printf '%s' "$details" | plist - pkg-version) || return 1
    app_version=$(plist "$APP/Contents/Info.plist" CFBundleVersion) || return 1
    "${2:-receipt_matches_app}" "$installed_version" "$app_version" || return 1
    while IFS= read -r entry; do
        case "$entry" in
            'Applications/Claude Guard.app/Contents/'*)
                listed+=("${entry#Applications/Claude Guard.app/}")
                ;;
            *) return 1 ;;
        esac
    done <<< "$inventory"
    [[ -n "$inventory" ]] &&
        [[ "$(printf '%s\n' "${listed[@]}" | /usr/bin/sort)" = "$(printf '%s\n' "${APP_FILES[@]}" | /usr/bin/sort)" ]]
}

verify_upgrade_source() {
    verify_installed
}

check_duplicate_bundle() {
    local matches match kind id
    matches=$(/usr/bin/mdfind 'kMDItemCFBundleIdentifier == "com.team.claude-guard"') ||
        stop 74 'cannot inspect duplicate bundle identities'
    while IFS= read -r match; do
        [[ -z "$match" || "$match" = "$APP" ]] && continue
        kind=$(presence "$match") || exit $?
        [[ "$kind" = absent ]] && continue
        [[ "$kind" = Directory ]] || stop 74 "unverified alternate bundle: $match"
        id=$(plist "$match/Contents/Info.plist" CFBundleIdentifier) ||
            stop 74 "unverified alternate bundle: $match"
        [[ "$id" != "$BUNDLE_ID" ]] || stop 74 "alternate bundle location: $match"
    done <<< "$matches"
}

preflight() {
    local kind installed_version edition
    [[ "$3" = / ]] || stop 74 'target must be the startup volume'
    read_receipts
    check_legacy
    kind=$(presence "$APP") || exit $?
    if has_receipt "$RECEIPT"; then
        if [[ "$kind" != Directory ]] || ! verify_upgrade_source; then
            stop 74 'user-mode receipt and installed payload do not match'
        fi
        installed_version=$(plist "$APP/Contents/Info.plist" CFBundleVersion) || stop 74 'unknown installed build'
        [[ "$BUILD_NUMBER" =~ ^[1-9][0-9]{0,8}$ &&
           "$installed_version" =~ ^[1-9][0-9]{0,8}$ && "$installed_version" -le "$BUILD_NUMBER" ]] ||
            stop 74 'target package would downgrade the installed build'
    elif [[ "$kind" != absent ]]; then
        if [[ "$kind" = Directory ]] && /usr/bin/codesign --verify --strict "$APP" 2>/dev/null &&
            [[ "$(plist "$APP/Contents/Info.plist" CFBundleIdentifier 2>/dev/null)" = "$BUNDLE_ID" ]]; then
            edition=$(plist "$APP/Contents/Info.plist" ClaudeGuardEdition 2>/dev/null || :)
            [[ -n "$edition" ]] || stop 78 'legacy app bundle without receipt'
        fi
        stop 74 'app exists without a matching user-mode receipt'
    fi
    check_duplicate_bundle
}

# Rendered only into the internal Beta installer and its matching removal tool.
beta_pin=/private/var/db/com.claudeguard.usermode-beta.cdhash
legacy_beta_hash=8d1434fc29eb7aba3a10eff0fa09eef42da7f660
read_receipts() {
    RECEIPTS=$(/usr/sbin/pkgutil --volume / --pkgs) || stop 74 'receipt database unreadable'
}

read_beta_pin() {
    local expected
    [[ ! -L "$beta_pin" && -f "$beta_pin" &&
       "$(/usr/bin/stat -f '%u:%Lp:%l:%z' "$beta_pin")" = 0:644:1:41 ]] || return 1
    IFS= read -r expected < "$beta_pin" || return 1
    [[ "$expected" =~ ^[0-9a-f]{40}$ ]] || return 1
    printf '%s\n' "$expected"
}

check_beta_signature() {
    /usr/bin/codesign --verify --deep --strict -R "=cdhash H\"$2\" and identifier \"$BUNDLE_ID\"" "$1"
}

check_app_signature() {
    local expected
    if [[ "$(presence "$beta_pin")" = absent ]]; then
        # First superseded PR build had no external pin. Accept only its exact app.
        expected=$legacy_beta_hash
    else
        expected=$(read_beta_pin) || return 1
    fi
    check_beta_signature "$1" "$expected"
}

check_incoming_signature() {
    check_beta_signature "$1" '@CDHASH@'
}

receipt_allows_retry() {
    [[ "$2" = "$BUILD_NUMBER" && "$2" =~ ^[1-9][0-9]{0,8}$ &&
       "$1" =~ ^[1-9][0-9]{0,8}$ && "$1" -le "$2" ]]
}

verify_upgrade_source() {
    verify_installed && return 0
    # The payload may already be installed while the pin or receipt is still old.
    # Require a protected pin, a matching receipt inventory and this package's exact app.
    read_beta_pin >/dev/null || return 1
    verify_installed check_incoming_signature receipt_allows_retry
}

check_member_signature() {
    /usr/bin/codesign --verify --strict "$1"
}

beta_preinstall() (
    preflight "$@"
    has_receipt "$RECEIPT" || return 0
    if [[ "$(presence "$beta_pin")" = absent ]]; then
        # Only the authenticated predecessor may establish migration evidence.
        verify_installed && check_beta_signature "$APP" "$legacy_beta_hash" ||
            stop 74 'cannot establish legacy Beta identity'
        tmp=$(mktemp "${beta_pin}.XXXXXXXX")
        trap 'rm -f "$tmp"' EXIT
        printf '%s\n' "$legacy_beta_hash" > "$tmp"
        chown root:wheel "$tmp"
        chmod -N "$tmp"
        chmod 0644 "$tmp"
        /usr/bin/perl -MIO::Handle -e 'open(my $f, "+<", $ARGV[0]) or die $!; $f->sync or die $!' "$tmp"
        mv -n "$tmp" "$beta_pin"
        [[ "$(read_beta_pin)" = "$legacy_beta_hash" ]] || stop 74 'migration pin publication failed'
    fi
    # Also cover retry after publication but before the original directory sync.
    /usr/bin/perl -MIO::Handle -e 'open(my $d, "<", $ARGV[0]) or die $!; $d->sync or die $!' "${beta_pin%/*}"
)

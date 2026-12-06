# Rendered only into the internal Beta installer and its matching removal tool.
beta_pin=/private/var/db/com.claudeguard.usermode-beta.cdhash
read_receipts() {
    RECEIPTS=$(/usr/sbin/pkgutil --volume / --pkgs) || stop 74 'receipt database unreadable'
}

check_app_signature() {
    local expected
    if [[ "$(presence "$beta_pin")" = absent ]]; then
        # First superseded PR build had no external pin. Accept only its exact app.
        expected=8d1434fc29eb7aba3a10eff0fa09eef42da7f660
    else
        [[ ! -L "$beta_pin" && -f "$beta_pin" && "$(/usr/bin/stat -f '%u:%Lp:%l' "$beta_pin")" = 0:644:1 ]] || return 1
        IFS= read -r expected < "$beta_pin" || return 1
        [[ "$expected" =~ ^[0-9a-f]{40}$ ]] || return 1
    fi
    /usr/bin/codesign --verify --deep --strict -R "=cdhash H\"$expected\" and identifier \"$BUNDLE_ID\"" "$1"
}

check_member_signature() {
    /usr/bin/codesign --verify --strict "$1"
}

#!/bin/bash
# Separate VM admin operation; do not run before this exact artifact set is approved.
set -euo pipefail
label=org.claudeguard.qa.pac-observe-v2
dir=/Library/GuardPACObservation
plist=/Library/LaunchDaemons/$label.plist
test "$(id -u)" = 0 || { echo 'requires separate administrator approval' >&2; exit 77; }
case ${1:-} in
  install)
    # Execute only from a root-owned, ACL-checked approved staging tree.
    test "$#" -eq 3
    uid=$2; service=$3
    cd /Library/GuardPACObservation-Staging
    # Trust anchor and signed record are provisioned separately from Dev artifacts.
    owner=/Library/GuardPACApproval
    /usr/bin/ssh-keygen -Y verify -f "$owner/allowed_signers" -I pac-owner -n guard-pac-stage2-install -s "$owner/approval.json.sig" < "$owner/approval.json"
    value() { /usr/bin/plutil -extract "$1" raw -o - "$owner/approval.json"; }
    [[ $(value action) = install-stage2-observe && $(value approver) = pac-owner ]]
    [[ $(value arch) = arm64 && $(uname -m) = arm64 ]]
    [[ $(value uid) = "$uid" && $(value service_uuid) = "$service" ]]
    vm_uuid=$(/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice | /usr/bin/awk -F'"' '/"IOPlatformUUID"/ {print $(NF-1)}')
    [[ -n $vm_uuid && $(value vm_uuid) = "$vm_uuid" ]]
    issued=$(value issued_epoch); expires=$(value expires_epoch)
    [[ $issued =~ ^[1-9][0-9]{9}$ && $expires =~ ^[1-9][0-9]{9}$ ]]
    now=$(date +%s)
    (( issued <= now && now < expires && expires - issued <= 86400 ))
    package_hash=$(value zip_sha256); caller_hash=$(value client_cdhash)
    helper_hash=$(value helper_cdhash)
    [[ $helper_hash =~ ^[0-9a-f]{40}$ ]]
    [[ $(value installer_sha256) = "$(shasum -a 256 "$0" | cut -d' ' -f1)" ]]
    [[ $(value commit) =~ ^[0-9a-f]{40}$ && -n $(value record_id) && -n $(value channel) ]]
    [[ $uid =~ ^[1-9][0-9]{0,8}$ && $service =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]
    [[ $package_hash =~ ^[0-9a-f]{64}$ && $caller_hash =~ ^[0-9a-f]{40}$ ]]
    cd /Library/GuardPACObservation-Staging
    printf '%s  stage2.zip\n' "$package_hash" | shasum -a 256 -c -
    test ! -e "$dir" && test ! -L "$dir" || exit 78
    test ! -e "$plist" && test ! -L "$plist" || exit 78
    if launchctl print "system/$label" >/dev/null 2>&1; then exit 78; fi
    umask 077
    mkdir -m 755 "$dir"
    # The installer owns only these newly created paths.
    created_plist=0
    rollback() {
      if [[ $created_plist = 1 ]]; then rm -f "$plist"; fi
      rm -f "$dir"/{helper,client,approval}
      rmdir "$dir" || true
    }
    trap rollback ERR
    for f in helper client; do unzip -p stage2.zip "$f" > "$dir/$f"; chmod 755 "$dir/$f"; codesign --verify --strict "$dir/$f"; done
    actual=$(codesign -dvvv "$dir/client" 2>&1 | sed -n 's/^CDHash=//p')
    actual_helper=$(codesign -dvvv "$dir/helper" 2>&1 | sed -n 's/^CDHash=//p')
    if [[ $actual != "$caller_hash" || $actual_helper != "$helper_hash" ]]; then rollback; exit 78; fi
    printf '%s %s %s\n' "$caller_hash" "$uid" "$service" > "$dir/approval"
    created_plist=1
    unzip -p stage2.zip helper.plist > "$plist"; chmod 644 "$plist"; plutil -lint "$plist"
    launchctl bootstrap system "$plist"
    trap - ERR
    ;;
  uninstall)
    test "$#" -eq 2
    [[ $2 =~ ^[0-9a-f]{64}$ ]]
    cd /Library/GuardPACObservation-Staging
    printf '%s  stage2.zip\n' "$2" | shasum -a 256 -c -
    for f in helper client; do cmp "$dir/$f" <(unzip -p stage2.zip "$f"); done
    cmp "$plist" <(unzip -p stage2.zip helper.plist)
    launchctl bootout "system/$label"
    rm "$plist" "$dir/helper" "$dir/client" "$dir/approval"
    rmdir "$dir"
    ;;
  *) exit 64 ;;
esac

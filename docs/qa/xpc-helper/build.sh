#!/bin/bash
set -euo pipefail
d=$1
mkdir "$d"
cd "$(dirname "$0")"
clang -arch arm64 -mmacosx-version-min=14 -Wall -Wextra -Werror -fblocks helper.c -framework Security -framework CoreFoundation -o "$d/helper"
codesign -fs - --options runtime --timestamp=none "$d/helper"
hash() { codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }
server=$(hash "$d/helper")
[[ $server =~ ^[0-9a-f]{40}$ ]]
clang -arch arm64 -mmacosx-version-min=14 -Wall -Wextra -Werror -fblocks "-DSERVER_RULE=\"cdhash H\\\"$server\\\"\"" client.c -o "$d/client"
codesign -fs - --options runtime --timestamp=none "$d/client"
(cd "$d" && shasum -a 256 client helper > SHA256SUMS)
echo "helper $server"
echo "client $(hash "$d/client")"

#!/bin/bash
set -eu
d=$1
mkdir -p "$d"/{approved,changed,copy}
clang -Wall -Werror -fblocks observer.c -framework Security -framework CoreFoundation -o "$d/observer"
clang -Wall -Werror -fblocks client.c -o "$d/approved/GuardCaller"
clang -Wall -Werror -fblocks '-DBUILD="changed"' client.c -o "$d/changed/GuardCaller"
for f in "$d/observer" "$d/approved/GuardCaller" "$d/changed/GuardCaller"; do
  codesign --force --sign - --options runtime --timestamp=none "$f"
done
cp -p "$d/approved/GuardCaller" "$d/copy/GuardCaller"

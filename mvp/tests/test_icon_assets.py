"""Offline checks for review 433 A. Read files only, never invoke the build."""
import hashlib
from pathlib import Path
import plistlib
import struct
import unittest
import zlib

MVP = Path(__file__).resolve().parents[1]
RES = MVP / "app/Resources"
STATES = "Checking Idle Connecting Connected Disconnecting Warning Paused Unconfirmed".split()
PNG = b"\x89PNG\r\n\x1a\n"

# SHA-256 of the original blobs at ceaad3aae07f9d303153760397a7d76981c87815.
DIGESTS = {
    "ClaudeGuard.icns": "89158aba79f1787fc64d9732000a271ae16403ce0a97964fb4cbd27716051847",
    "Menu/18/CheckingTemplate.png": "0b989fc14de328280e3d7f3b36b26feb27192702e22298857b05bfdcab382f70",
    "Menu/18/CheckingTemplate@2x.png": "3c717212eaafcffc5486f272be4ddbfe3e066e21a034bd783218dc35683b4354",
    "Menu/18/ConnectedTemplate.png": "4c9a61325b49bcd11137b87fdda40dd108a11ab25850e6fa267f6b03f3f0d4f5",
    "Menu/18/ConnectedTemplate@2x.png": "71817190b6b36bd9dde1e002dd8c5c1f9234c3bfd216393f17e783b3c510a7ed",
    "Menu/18/ConnectingTemplate.png": "8da47739dbb6cdbac0d459b7ccf9bc3918cfe37e9eeb3a9b79db2940e33248d0",
    "Menu/18/ConnectingTemplate@2x.png": "51a4f553cff82d4c310d1f31d3b6434df73baff07cd4b05d8daefe328247cb17",
    "Menu/18/DisconnectingTemplate.png": "b0c424414d864bf365c7605ee7a926f9b5b524e9fe2493c9f976db5ca57c86c5",
    "Menu/18/DisconnectingTemplate@2x.png": "bc3f735fb45924f5b319f717379fb1023728dfea0bafbcf93a8df81192daae74",
    "Menu/18/IdleTemplate.png": "1b85e0ba90996844be307775c4c244ef0a5903282788a260a1328b561ace0203",
    "Menu/18/IdleTemplate@2x.png": "af2e54c342417be54626a80ab4d7d1f94c011668cfe6abfb170cc81cce223da8",
    "Menu/18/PausedTemplate.png": "d5f7af0deced3057ab1e68b12e938b8cf0af4c165cc55757a2165cec43474809",
    "Menu/18/PausedTemplate@2x.png": "2fb8d7faf983e441f4a84b2ff1e4bb94228cd962e4ea2297cbddedb9a9de74b6",
    "Menu/18/UnconfirmedTemplate.png": "745ab4740e6bfee4ac819078e1adf434cbb5423fcecddb68fdcac221d9b16f80",
    "Menu/18/UnconfirmedTemplate@2x.png": "1bcd2a836239a7c4acad239ccfcf9fcde788a377294dd4445db4a932bd06113e",
    "Menu/18/WarningTemplate.png": "8b06ad273f865dee204e94769d0a1306f4a850a218b5fefb8b9acccacf983917",
    "Menu/18/WarningTemplate@2x.png": "00ea80611021b48dd3e62a4f4c063db474e8e7d18a21467d6bb807a72df298be",
}


class IconAssets(unittest.TestCase):
    def test_reviewed_bytes(self):
        self.assertEqual(len(DIGESTS), 17)
        for name, expected in DIGESTS.items():
            with self.subTest(name=name):
                path = RES / name
                self.assertFalse(path.is_symlink())
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), expected)

    def check_png(self, data, side):
        self.assertEqual(data[:16], PNG + b"\0\0\0\rIHDR")
        self.assertEqual(struct.unpack(">II", data[16:24]), (side, side))

    def test_icns_slots(self):
        slots = {"ic04": 16, "ic11": 32, "ic05": 32, "ic12": 64, "ic07": 128,
                 "ic13": 256, "ic08": 256, "ic14": 512, "ic09": 512, "ic10": 1024}
        data = (RES / "ClaudeGuard.icns").read_bytes()
        self.assertEqual(data[:8], struct.pack(">4sI", b"icns", len(data)))
        pos = 8
        while pos < len(data):
            kind, size = struct.unpack_from(">4sI", data, pos)
            self.assertGreater(size, 8)
            self.assertLessEqual(pos + size, len(data))
            payload = data[pos + 8:pos + size]
            pos += size
            if kind == b"info":
                continue
            side = slots.pop(kind.decode())
            if kind not in (b"ic04", b"ic05"):
                self.check_png(payload, side)
                continue
            # Count decompressed samples in the four ICNS RLE channels.
            self.assertEqual(payload[:4], b"ARGB")
            i = 4
            for _ in range(4):
                samples = 0
                while samples < side * side:
                    code = payload[i]
                    samples += code + 1 if code < 128 else code - 125
                    i += code + 2 if code < 128 else 2
                self.assertEqual(samples, side * side)
            self.assertEqual(i, len(payload))
        self.assertFalse(slots)

    def test_menu_templates(self):
        menu = RES / "Menu/18"
        sizes = {f"{state}Template{suffix}.png": side for state in STATES
                 for suffix, side in (("", 18), ("@2x", 36))}
        self.assertEqual({p.name for p in menu.iterdir()}, set(sizes))
        for name, side in sizes.items():
            with self.subTest(name=name):
                data = (menu / name).read_bytes()
                self.check_png(data, side)
                self.assertEqual(data[24:29], bytes([8, 6, 0, 0, 0]))  # RGBA8
                compressed = bytearray()
                pos = 8
                while pos < len(data):
                    size, kind = struct.unpack_from(">I4s", data, pos)
                    if kind == b"IDAT":
                        compressed.extend(data[pos + 8:pos + 8 + size])
                    pos += size + 12
                raw = zlib.decompress(compressed)
                stride = 1 + 4 * side
                self.assertEqual(len(raw), stride * side)
                alpha = set()
                for start in range(0, len(raw), stride):
                    self.assertLessEqual(raw[start], 4)
                    row = raw[start + 1:start + stride]
                    # All PNG predictors preserve zero RGB and zero alpha.
                    for channel in range(3):
                        self.assertFalse(any(row[channel::4]))
                    alpha.update(row[3::4])
                self.assertEqual(raw[4], 0)  # transparent top-left pixel
                self.assertTrue(any(alpha))

    def test_plist_icon_and_build_number(self):
        data = (MVP / "app/Info.plist").read_bytes()
        info = plistlib.loads(data)
        self.assertEqual(info["CFBundleIconFile"], "ClaudeGuard")
        self.assertEqual(info["CFBundleShortVersionString"], "0.3.6")
        self.assertEqual(info["CFBundleVersion"], "43")
        self.assertNotIn("LSUIElement", info)
        self.assertEqual(info["NSHumanReadableCopyright"], "Claude Guard MVP")
        baseline = data.replace(b"<string>43</string>", b"<string>20</string>", 1).replace(b"\t<key>CFBundleIconFile</key>\n\t<string>ClaudeGuard</string>\n", b"", 1)
        self.assertEqual(hashlib.sha256(baseline).hexdigest(),
                         "99fd844ce1d81e3aff6c94bf45c52876c5f3f1ee22c2daf69d00ebd48d7b336b")

    def test_build_scope(self):
        script = (MVP / "build.sh").read_bytes().decode("utf-8")
        # Pin all bytes, including icon handling. Build 43 embeds the frozen
        # packaging plist in both diagnostics producers, never in VERIFY_ONLY.
        self.assertEqual(hashlib.sha256(script.encode()).hexdigest(),
                         "fccecb22018b51dfe889666a433664e1789d1e4e7a1504a4de669e8d695122bb")
        commands = [" ".join(line.split()) for line in script.replace("\\\n", " ").splitlines()
                    if line.lstrip().startswith("swiftc ")]
        prefix = "swiftc -O -parse-as-library"
        target = "-target arm64-apple-macos13.0"
        metadata = '"${DIAG_INFO[@]}"'
        self.assertIn('cp "$PLIST" "$BUILD/Info.plist"', script)
        self.assertIn('cp "$BUILD/Info.plist" "$APP/Contents/Info.plist"', script)
        self.assertIn('DIAG_INFO=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __cg_info -Xlinker "$BUILD/Info.plist")', script)
        shared = '"$HERE/app/main.swift" "$HERE/app/Menu036Core.swift"'
        diagnostics = ('"$HERE/app/Diagnostics40.swift" "$HERE/app/Diagnostics40Publisher.swift" '
                       '"$HERE/app/Diagnostics40Recorder.swift" "$HERE/app/Diagnostics40Runtime.swift"')
        gui = '"$HERE/app/Diagnostics40Bridge.swift" "$HERE/app/Diagnostics40GUI.swift"'
        self.assertEqual(commands, [
            f'{prefix} {target} {metadata} -o "$BUILD/ClaudeGuardMVP" {shared} {diagnostics} {gui}',
            f'{prefix} -D AGENT_CLI {target} {metadata} -o "$CLI/guard-cli" {shared} "$HERE/cli/AgentCLI.swift" '
            f'{diagnostics} "$HERE/cli/Diagnostics40CLI.swift"',
            f'{prefix} -D VERIFY_ONLY {target} -o "$CLI/verify-runtime" "$HERE/app/main.swift"',
        ])
        self.assertEqual(script.count("Menu036Core.swift"), 2)
        self.assertNotRegex(script, r'UT\.swift|MENU036_(?:CORE_)?TEST')
        names = script.split("MENU_ICONS=(\n")[1].split(")")[0].split()
        self.assertEqual(names, [s + "Template" for s in STATES])
        checks, rest = script.split('step "compile"')
        assembly, package = rest.split('step "ad-hoc codesign"')
        archive = package.split('ditto -c -k --keepParent "$APP" "$ZIP"')[1]
        self.assertIn('APP_ICON_SRC="$HERE/app/Resources/ClaudeGuard.icns"', checks)
        self.assertIn('MENU_ICON_DIR="$HERE/app/Resources/Menu/18"', checks)
        self.assertIn('iconutil -c iconset', checks)
        slots = checks.split("for slot in ")[1].split("; do")[0].split()
        self.assertEqual(slots, [f"{n}x{n}{scale}" for n in (16, 32, 128, 256, 512)
                                 for scale in ("", "@2x")])
        for block in (checks, assembly, archive):
            self.assertIn('for icon in "${MENU_ICONS[@]}"; do', block)
        self.assertIn('Print :CFBundleIconFile', checks)
        self.assertIn('Contents/Info.plist" | cmp - "$PLIST"', archive)
        for src, dest in [("$APP_ICON_SRC", "ClaudeGuard.icns"),
                          ("$MENU_ICON_DIR/${icon}.png", "${icon}.png"),
                          ("$MENU_ICON_DIR/${icon}@2x.png", "${icon}@2x.png")]:
            self.assertIn(f'[ -s "{src}" ] ||', checks)
            self.assertIn(f'cp "{src}" "$APP/Contents/Resources/{dest}"', assembly)
            self.assertIn(f'unzip -p "$ZIP" "ClaudeGuardMVP.app/Contents/Resources/{dest}" | cmp - "{src}"', archive)


if __name__ == "__main__":
    unittest.main()

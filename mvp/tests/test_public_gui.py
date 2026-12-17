"""Offline release check. Pass the standalone production GUI executable, never a key."""
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = (root / "app/main.swift").read_text()
binary = Path(sys.argv[1])
if binary.name != "ClaudeGuardMVP" or not binary.is_file():
    raise SystemExit("expected the compiled ClaudeGuardMVP executable")
data = binary.read_bytes()
assert b"guiExplicitTeamKeyPathV1" in data
legacy = re.search(r'defaultTeamKey: URL.*?appendingPathComponent\("([^"]+)"', source, re.S)[1]
fixture = source.split("enum UIStateMachineTest {", 1)[1].split("final class AppDelegate", 1)[0]
uuid = re.search(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', fixture)[0]
ip = re.search(r'Redactor.maskIP\("([0-9.]+)"', fixture)[1]
for payload in (data, (root / "app/Info.plist").read_bytes(), (root / "build.sh").read_bytes()):
    for token in (legacy, Path(legacy).name, uuid, ip, "UIStateMachineTest",
                  "Internal MVP", "Not for distribution", "--ui-state-test"):
        for encoding in ("utf-8", "utf-16le", "utf-16be"):
            if token.encode(encoding) in payload:
                raise SystemExit("production fixture or internal-only text detected")
model = source.split("final class AppModel:", 1)[1].split("// MARK: - Native Theme", 1)[0]
assert '"teamKeyPath"' not in model and "Env.defaultTeamKey" not in model
assert "panel.directoryURL" not in model and "persistentDomain(forName:" in model
load = model.split("func loadTeamKey(", 1)[1].split("// MARK: connect", 1)[0]
assert load.index("GUIKeySelection.valid") < load.index("fileExists") < load.index("URL(fileURLWithPath:")
assert "UserDefaults" not in load and "TeamKeyReader.load(" in load
save = 'UserDefaults.standard.set(teamKeyPath, forKey: GUIKeySelection.preference)'
assert source.count(save) == 1
selection = model.split("func importTeamKey()", 1)[1].split("func disableSystemProxy()", 1)[0]
assert selection.index("panel.runModal() == .OK") < selection.index("loadTeamKey()") < selection.index(
    "teamKey != nil && teamKeyStatus.isUsable") < selection.index(save)
print("Public GUI fixture isolation, preference and import checks passed")

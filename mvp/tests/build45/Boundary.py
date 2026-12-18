"""Reuse build44 effect checks, then require exact allowed rule edits."""
import runpy
from pathlib import Path
b = runpy.run_path(str(Path(__file__).resolve().parents[1]/"build44/Boundary.py"))
git, root = b["git"], b["ROOT"]
base = "3bc40d26834c37139387f1521c4152911770d025"
assert git("rev-parse",base+"^{tree}").strip()=="d250b559c1508d7f2817f30c0bfc039e18ef1d08"
names = {"mvp/app/"+x for x in ["Diagnostics40.swift","Diagnostics40Recorder.swift","main.swift","Info.plist"]}
diff = git("diff","--name-only",base,"--")+git("ls-files","--others","--exclude-standard")
assert {p for p in diff.splitlines() if not p.startswith("mvp/tests/")} == names
for path in names:
    before = git("show",base+":"+path)
    after = (root/path).read_text()
    if path == b["PLIST"]:
        assert after == before.replace("<string>44</string>","<string>45</string>")
        continue
    b["check_product"](path,before,after)
    if path == b["MAIN"]:
        a = after.index("    // Plain YAML scalar.")
        z = after.index("    static func rulesBlock",a)
        assert after[a:z].count("\n")==4 and after[a:z].count("static let")==1
        cleaned = (after[:a]+after[z:]).replace("        lines.append(mcpRule)\n","",1)
        assert cleaned.replace("        + [ConfigBuilder.mcpRule]\n","",1)==before
        assert "let key = try? TeamKeyReader.decode" in after
        assert "let yaml = try? ConfigBuilder.tunConfig(key," in after
        assert "let yaml = try ConfigBuilder.tunConfig(tk," in after
cli = (root/"mvp/cli/AgentCLI.swift").read_text()
assert cli.index("let tk = try? TeamKeyReader.decode(raw)") < cli.index("ConfigBuilder.tunConfig(tk,") < cli.index('let r = helper("start")')
assert 'contentsEqual(atPath: installed.path' in cli
assert 'if ! "$MIHOMO" -t' in (root/"mvp/app/Resources/start-mihomo.sh").read_text()
b["self_test"](git("show",b["BASE"]+":"+b["MAIN"]))
print("45 scope, calls, first-loss protection, signed GUI/CLI/verify path checks passed")

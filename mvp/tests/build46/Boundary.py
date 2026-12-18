"""Limit changes to the five approved files and reuse effect and monitor guards."""
import runpy
from pathlib import Path
b = runpy.run_path(str(Path(__file__).resolve().parents[1]/'build44/Boundary.py'))
git, root = b["git"], b["ROOT"]
base = "ce37ea385fd1fa29886d4409cc5bfc6a5362144b"
names = {"mvp/app/"+f for f in ("main.swift","Diagnostics40.swift","Diagnostics40Runtime.swift","Diagnostics40Recorder.swift","Info.plist")}
diff = git("diff","--name-only",base,"--")+git("ls-files","--others","--exclude-standard")
assert {p for p in diff.splitlines() if not p.startswith("mvp/tests/build46/")} == names
for path in names:
    before, after = git("show",base+":"+path), (root/path).read_text()
    if path == b["PLIST"]:
        assert after == before.replace("<string>45</string>", "<string>46</string>")
        continue
    b["check_product"](path,before,after)
    if path == b["MAIN"]:
        def watch(text):
            return text[text.index("func verifyIPv6Session("):text.index("/// Manual exit check invoked")]
        assert watch(before)==watch(after)
        assert after.count("?.stopping(")==after.count("?.stopped(")==after.count("Shell.runAsAdmin(script: Env.stopScript)")==3
        assert after.count("Identity46.sample(")==1
    if path.endswith("Runtime.swift"):
        assert after.count("sysctl(")==after.count("if_nametoindex(")==1
        assert "sysctl(&mib, 4, &info, &bytes, nil, 0)" in after
        assert 'guard let first = read(), first == read()' in after
b["self_test"](git("show",b["BASE"]+":"+b["MAIN"]))
print("46 five-file scope, watch byte equality, stop sites, bounded reads and unchanged effects passed")

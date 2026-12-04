"""Run the unprivileged, read-only XPC exercise in a macOS GUI login."""
import os
import plistlib
import re
import select
import subprocess as sp
import sys
import tempfile
import time
import uuid
from pathlib import Path

if os.geteuid() == 0:
    sys.exit("requires ordinary GUI user")
base = Path(sys.argv[1]).resolve()
approved = base / "approved/GuardCaller"
name = "local.guard-qa.observe." + uuid.uuid4().hex
target = "gui/" + str(os.getuid())
service = str(uuid.uuid4())
signature = sp.check_output(["codesign", "-dvvv", str(approved)], stderr=sp.STDOUT, text=True)
digest = re.search(r"^CDHash=([0-9a-f]+)$", signature, re.M)[1]
if len(sys.argv) == 3:
    if digest != sys.argv[2]:
        sys.exit("candidate differs from independently approved CDHash")
    for path in (base / "observer", approved, *approved.parents):
        st = path.stat()
        if st.st_uid or st.st_mode & 0o022 or path.is_symlink():
            sys.exit(f"deployment ownership/mode failed: {path}")
    print("protected installation: POSIX checks passed; verify ACLs separately")
else:
    print("developer control only: user-writable installation")
print("candidate", digest, "uid", os.getuid(), flush=True)
def check(client, requested, expected):
    output = sp.check_output([str(client), name, requested], text=True, timeout=18).strip()
    print(client.parent.name, output, flush=True)
    assert output.split()[-1] == expected, (output, expected)

with tempfile.TemporaryDirectory() as temp:
    plist = Path(temp) / (name + ".plist")
    plist.write_bytes(plistlib.dumps(dict(Label=name, ProgramArguments=[
        str(base/"observer"), name, str(approved), 'cdhash H"' + digest + '"', service],
        MachServices={name: True})))
    sp.run(["launchctl","bootstrap",target,str(plist)],check=True)
    try:
        check(approved,service,"observe-ok")
        check(base/"changed/GuardCaller",service,"code-rejected")
        copy = Path(temp) / "GuardCaller"
        copy.write_bytes(approved.read_bytes())
        copy.chmod(0o700)
        check(copy,service,"installation-rejected")
        check(approved,str(uuid.uuid4()),"service-denied")
        with sp.Popen([str(approved),name,service,"hold"], stdin=sp.PIPE,stdout=sp.PIPE,text=True) as p:
            assert select.select([p.stdout],[],[],15)[0] and p.stdout.readline().strip().endswith("observe-ok")
            sp.run(["launchctl","kill","SIGUSR1",target+"/"+name],check=True)
            # A request on the held connection must see revocation.
            time.sleep(.3)
            output=p.communicate("\n",timeout=15)[0].strip()
            print("held",output,flush=True)
            assert p.returncode == 0 and output.endswith("stale-connection")
        check(approved, service, "observe-ok")
    finally:
        sp.run(["launchctl","bootout",target+"/"+name],check=True)

"""Compile actual readers/builders with an ephemeral test trust anchor."""
from pathlib import Path
import hashlib, os, re, subprocess as sp, tempfile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = "3bc40d26834c37139387f1521c4152911770d025"
CORE = Path(os.environ.get("MIHOMO_SRC", Path.home()/".claude-guard-admin/stage-arm64/mihomo")).resolve()
assert hashlib.sha256(CORE.read_bytes()).hexdigest() == "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
S = "claudemcpcontent.com"
RX = r"(?i)^(?:(?![a-z0-9-]{64})[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+claudemcpcontent\.com\.?$"
RULE = "DOMAIN-REGEX,"+RX+",PROXY"
HEAD = ["IP-CIDR6,::/0,REJECT,no-resolve"]
TAIL = ["IP-CIDR,160.79.104.0/23,PROXY,no-resolve",
        "AND,((IP-CIDR,117.131.35.214/32,no-resolve),(DST-PORT,80/443),(NOT,((DOMAIN-REGEX,.+)))),PROXY",
        "MATCH,DIRECT"]
DOMAINS = {"legacy":["example.org","claude.ai"],"fresh":["example.net"],"empty":[],"apex":[S]}
EXTRA = ["claude.ai","ipinfo.io","iplocation.net","claude.fedstart.com"]

def source(v):
    name = "mvp/app/main.swift"
    s = (ROOT/name).read_text() if v == 45 else sp.check_output(["git","show",BASE+":"+name],cwd=ROOT,text=True)
    reader = s[s.index("struct Relay:"):s.index("#if VERIFY_ONLY\n// Installed separately")]
    reader = reader[:reader.index("    static func adminPublicKeyData")] + """
    static func adminPublicKeyData() throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]).appendingPathComponent("test.pub"))
    }
""" + reader[reader.index("    static func load(path:"):]
    check = s[s.index("func rulesSelftest("):s.index("// MARK: - App lifecycle")]
    return "import Foundation\nimport CryptoKit\n"+reader+check+(HERE/"Rules.swift").read_text()

def check_core(path, ok=True):
    r = sp.run([CORE,"-t","-d",path.parent,"-f",path],cwd=path.parent,
               env={"HOME":str(path.parent),"PATH":"/usr/bin:/bin"},capture_output=True,timeout=15)
    assert (r.returncode == 0) == ok, (path.name,r.returncode,r.stdout[:600],r.stderr[:300])

def first(lines, host, address="192.0.2.1", port=443):
    """Pure first-match double. Test the serialized strings, not network traffic."""
    import ipaddress
    ip = ipaddress.ip_address(address)
    for line in lines:
        kind, value, *rest = line[4:].split(",")
        if kind in ("IP-CIDR6","IP-CIDR") and ip in ipaddress.ip_network(value):
            return kind
        if kind == "DOMAIN-SUFFIX" and (host == value or host.endswith("."+value)):
            return kind
        if kind == "DOMAIN-REGEX" and re.search(value,host,re.ASCII):
            return kind
        if kind == "AND" and not host and address == "117.131.35.214" and port in (80,443):
            return kind
        if kind == "MATCH":
            return value
    raise AssertionError("no terminal rule")

def matrix(d):
    for v in (44,45):
        swift = d/"main.swift"
        swift.write_text(source(v))
        exe = d/("read"+str(v))
        sp.run(["swiftc",swift,"-o",exe],check=True)
        if v == 44:
            sp.run([exe,d,"issue"],check=True)
        sp.run([exe,d,str(v)],check=True)
        for name,domains in DOMAINS.items():
            suffixes = list(dict.fromkeys(domains + EXTRA))
            expected = HEAD+["DOMAIN-SUFFIX,"+x+",PROXY" for x in suffixes]+([RULE] if v==45 else [])+TAIL
            for variant in ("0","1"):
                path=d/(name+variant+".yaml")
                yaml=path.read_text()
                assert yaml.count("\nrules:\n")==1
                lines=yaml.split("\nrules:\n")[1].splitlines()
                assert lines == ["  - "+rule for rule in expected]
                mcp="a.b."+S
                expected_mcp = "DOMAIN-SUFFIX" if name=="apex" else ("DOMAIN-REGEX" if v==45 else "DIRECT")
                assert first(lines,mcp)==expected_mcp
                assert first(lines,S)==("DOMAIN-SUFFIX" if name=="apex" else "DIRECT")
                assert first(lines,mcp,"2001:db8::1")=="IP-CIDR6"
                assert first(lines,mcp,"160.79.104.1")==("IP-CIDR" if expected_mcp=="DIRECT" else expected_mcp)
                assert first(lines,"other.invalid","160.79.104.1")=="IP-CIDR"
                assert first(lines,"","117.131.35.214")=="AND"
                assert first(lines,"","117.131.35.214",22)=="DIRECT"
                assert first(lines,"other.invalid","117.131.35.214")=="DIRECT"
                assert first(lines,"x.livepreview.claude.ai")=="DOMAIN-SUFFIX"
                assert first(lines,"x.livepreview.claude.app")=="DIRECT"
                assert first(lines,"x."+S+".invalid")=="DIRECT"
                check_core(path)
                if v==45 and name=="empty":
                    if variant=="0" and os.getenv("MIHOMO_SOURCE"):
                        import sys
                        serialized = next(line for line in lines if line.startswith("  - DOMAIN-REGEX,"))
                        fields = serialized.split(",")
                        assert len(fields)==3 and fields[-1]=="PROXY"
                        sp.run([sys.executable,"-B",HERE/"CoreMatch.py",os.environ["MIHOMO_SOURCE"]],
                               env=dict(os.environ,RX45=fields[1]),check=True)
                    bad=d/"invalid.yaml"
                    bad.write_text(yaml.replace(RX,"["))
                    check_core(bad,False)
        print("build",v,"signed fixture matrix x TUN/mixed and bundled -t passed")
    for label in ["a","a.b","x-2.z","0","A"*63]:
        for end in (S,S.upper()+"."):
            assert re.fullmatch(RX,label+"."+end,re.ASCII)
    for host in [S,S+".","."+S,"x"+S,"a."+S+".org","a."+S+"..","x.."+S,"-x."+S,"x-."+S,
                 "a_b."+S,"a"*64+"."+S,"a.claudemcpcontentXcom","a.livepreview.claude.app",
                 "a.livepreview.claude.ai","claude.app","160.79.104.1","117.131.35.214",""]:
        assert not re.fullmatch(RX,host,re.ASCII)
    print("MCP positive/negative and invalid regex rejection passed")

with tempfile.TemporaryDirectory() as tmp:
    matrix(Path(tmp).resolve())

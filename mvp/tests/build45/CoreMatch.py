"""Pinned rule implementation in an isolated module. No sockets or client starts."""
from pathlib import Path
import tempfile, hashlib, subprocess, os, sys

src = Path(sys.argv[1]).resolve()
def read(path, digest):
    data=(src/path).read_bytes()
    assert hashlib.sha256(data).hexdigest()==digest
    return data.decode()

rule=read("rules/common/domain_regex.go","633c5e4ee35c0ae205c008d6f105486d9a1ff0e2ae0fa6f89fe9d479b050203f")
metadata=read("constant/metadata.go","ea17eb033f6b82ec8d7882a7608a04db2edd785eef9c2a50ffe191cb2674afc4")
start=metadata.index("func (m *Metadata) RuleHost() string {")
host=metadata[start:metadata.index("\n}",start)+2]
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    (d/"go.mod").write_text("module github.com/metacubex/mihomo\n\ngo 1.20\nrequire github.com/dlclark/regexp2 v1.12.0\n")
    (d/"go.sum").write_text("""github.com/dlclark/regexp2 v1.12.0 h1:0j4c5qQmnC6XOWNjP3PIXURXN2gWx76rd3KvgdPkCz8=
github.com/dlclark/regexp2 v1.12.0/go.mod h1:DHkYz0B9wPfa6wondMfaivmHpzrQ3v9q8cnmRbL6yW8=
""")
    (d/"constant").mkdir()
    (d/"constant/meta.go").write_text("""package constant
type RuleType int
const DomainRegex RuleType = 1
type Rule interface{}
type RuleMatchHelper struct{}
type Metadata struct { Host, SniffHost string }
"""+host)
    (d/"domain_regex.go").write_text(rule)
    (d/"base.go").write_text("package common\ntype Base struct{}\n")
    (d/"case_test.go").write_text(r'''package common
import ("testing"; "strings"; "os"; C "github.com/metacubex/mihomo/constant"; "github.com/dlclark/regexp2")
func TestSerialized(t *testing.T){
 rx:=os.Getenv("RX45")
 impl,err:=NewDomainRegex(rx,"PROXY"); if err!=nil {t.Fatal(err)}
 bare,err:=regexp2.Compile(rx,regexp2.None); if err!=nil {t.Fatal(err)}
 s:="claudemcpcontent.com"
 pos:=[]string{"A.B.CLAUDEMCPCONTENT.COM","A.B.CLAUDEMCPCONTENT.COM.","a."+s,"a-B.1."+s,strings.Repeat("X",63)+"."+s}
 neg:=[]string{"",s,s+".","."+s,"A.."+s,"x"+s,"A."+s+".org","-x."+s,"x-."+s,"x_."+s,"a."+s+"..","a.claudemcpcontentXcom",strings.Repeat("A",64)+"."+s,"claude.app","x.livepreview.claude.app","x.livepreview.claude.ai","192.0.2.1","::1"}
 for i,h:=range append(pos,neg...){
  want:=i<len(pos)
  a,_:=impl.Match(&C.Metadata{Host:h},C.RuleMatchHelper{})
  b,_:=impl.Match(&C.Metadata{Host:"",SniffHost:h},C.RuleMatchHelper{})
  c,e:=bare.MatchString(h)
  if a!=want||b!=want||c!=want||e!=nil {t.Fatalf("case %d: %v %v %v %v",i,a,b,c,e)}
 }
 t.Log("23 cases x Host/SniffHost/no external flags passed")
}
''')
    env=dict(os.environ,GOPROXY="off",GOWORK="off",GOFLAGS="-mod=readonly",GOTOOLCHAIN="local",CGO_ENABLED="0")
    subprocess.run(["go","test","-v","-count=1","."],cwd=d,env=env,check=True)

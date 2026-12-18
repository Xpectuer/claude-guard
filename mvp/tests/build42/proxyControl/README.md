# build42 方案 A 共享代理控制层

FTPPassive 增量基线 `07a8efb3d76abf0fd0e40a2e5e17a53cc00a3f74`。早期 S5 修复基线 `5a216123be21f67f93c63c885eb914c4cdec097c`。按 PROXY 第 2、3 条与 SPEC 稿 9 核对。仅用 Swift 独立 UT，不启动产品。先静核下面抽取范围和本目录 main.swift。CommandResult、SystemProxyState、SystemProxyControl 按原文抽取，排除产品 Shell、Env 和所有启动逻辑。三个 CLI 分支仅将 exit 改为 return、print 局部捕获，保留 fflush。Shell.run 只有内存队列，逐项比对路径与全部参数，无执行后端，无子进程、网络、授权、文件或真实配置访问。Swift 编译与测试产物限临时目录。

## 在仓库根目录用 zsh 复现

```sh
set -eu
d=$(mktemp -d)
trap 'find "$d" -depth -delete' EXIT
src=mvp/app/main.swift
{
  echo 'import Foundation'
  sed -n '/^struct CommandResult {/,/^}/p; /^struct SystemProxyState {/,/^}/p; /^enum SystemProxyControl {/,/^}/p' "$src"
  echo 'func proxyCommand(_ arg: String) -> Int32 {'
  echo 'func print(_ text: String) { printed.append(text) }'
  echo 'switch arg {'
  sed -n '/^        case "--proxy-off":/,/^        case "--claude-trace-test":/{ /claude-trace-test/d; s/exit(/return (/g; p; }' "$src"
  echo 'default: fatalError("unexpected command") } }'
} > "$d/Control.swift"
cp mvp/tests/build42/proxyControl/main.swift "$d/main.swift"
if grep -En 'Process[.(]|Pipe\(|FileManager|contentsOf|URLSession|runAsAdmin|posix_spawn|system\(|^enum Shell ' "$d/Control.swift"; then exit 1; fi
for opt in -Onone -O; do
  swiftc "$opt" -module-cache-path "$d/cache" "$d/Control.swift" "$d/main.swift" -o "$d/test"
  "$d/test"
done
```

## 预期和实得

普通与优化两轮均为 `PASS cases=629 calls=12588 setters=107 peakSteps=41`。断言用 fatalError，两轮均生效。每条记录的命令和顺序由 main.swift 的 Step 队列给定，多调、漏调、参数或顺序错误立即失败。一个 R 为首清单、每个活动服务依次读 HTTP、HTTPS、SOCKS、PAC、发现、一次动态 scutil、末清单。三活动服务外加一停用服务时 18 次，单活动服务时 8 次。W 仅为指定项对应的状态 setter 和 off 参数。

|案|输入和预期|两轮实得|
|---|---|---|
|S1|15:14 窗，同 PID 14:21 旧开标签，实际三服务关，15:12 重连、超时、清理各只读|4R，72 读，零写，四次 off|
|S2|15:19 窗，开时拒连依据，显式关，重试、断开、旧开标签、失败清理，次日重开再关|R、RWR、4R、RWR，162 读，2 次仅关 HTTP，首读 on，两个关闭均成功，其余 off|
|S3 独立开关|全关不写，第二服务远端其他端口单项开，PAC 关仍有 URL，发现单独开|全关 R 成功。五项各 R 得 on、RWR 成功，仅对应项写一次。PAC 只用 -setautoproxystate|
|S3 混合与失败|三服务 5 项开，正常及首写失败；取消但读回关、静默未关、用户另开发现|各 R+5W+R，顺序 HTTP、SOCKS、HTTPS、PAC、发现，仅正常成功。其余三案各 RWR 均报错，不回滚|
|S3 清单|同集乱序及读回整组换为另一服务|乱序 RWR 成功，换组 18 读、1 写、8 读失败|
|S4 顶层|restore 拒绝，status 只报三态，off 先提示|restore 零调用返回 1。status 两次各 R 得 off/on 返回 0，空清单一次得 unknown 返回 1。off 正常 RWR 返回 0，空清单一次拒写返回 1|
|S5 旧件|缺失、损坏、过期、同代、全关、链接、已有隔离件均只作标签|每标签 R 得 off、RWR 成功。静核抽取范围无路径、存在性检查和读写代码|
|S5 读错|首表空、全停用、重复服务或表头、异常字符；18 个位置逐个非零；五组空、缺项、重复、矛盾、错误端口、伪 Yes、PAC 空或 URL 无效、发现误用 Enabled|首表无效只读一次，其余 R，inspect 为 unknown，disable 报错零写。18 处写后读错各先 RW 再按同规则读回，均报错。关态空地址端口 0、空置 PAC 为 off，file PAC 开为 on|
|S5 动态与漂移|五项逐一动态开且服务全关、相符开启、关闭后冲突；坏字典、非 0/1、截断、重复、缺端点、动态无效但服务开、末表漂移|分别 unknown、on、RWR 报错；异常均 unknown 拒写，写后末表漂移亦报错。旧构造兼容，开态摘要只有类型，失证 isValid=false、摘要 unknown，旧布尔保守阻止显示 off|
|S6|每窗分别交叉无监听、预期、其他、未知和 IPv4/IPv6 回环、通配 4×4；7890 仅合成标签|各 16 组完整复跑，与各自 S1/S2 基线同序同次数同结果，无监听探测|

## FTPPassive 增量复现

复现首败时，保留本目录新增用例，把上方脚本中的 `src=mvp/app/main.swift` 替换为以下两行。

```sh
src="$d/baseline.swift"
git show 07a8efb:mvp/app/main.swift > "$src"
```

首败记录时仅在临时测试副本中把 check 的 fatalError 改成打印同一消息并 exit(1)，循环中继续下一模式。两模式均通过原 483 案，随后报 `S5 FTPPassive : 0 alone line 69 state, call 9598`。三服务全关，动态字典仅含该字段，基线按未知键拒绝，预期 off。复跑修复版使用原 fatalError 和上方完整脚本。

新增 146 案。缺省沿用原用例。单独 0、1 或配 FTPEnable 为 0 均读 off，单独字段显式关闭 R 零写。两值各与五项逐项交叉，服务和动态同开读 on，RWR 仅关对应项，读回含 FTPPassive 和 FTPEnable 为 0 时成功。服务全关与动态开冲突、FTPEnable 为 1、重复同值或异值、非法标量、空值、数组、嵌套字典、未知键及残缺端点均 unknown，显式关闭 R 拒写。非法值在写后读回出现时 RWR 报错。原空字典拒绝保留。

仅证合成输入下的解析和共享控制层行为。SDK 定义不能证明 macOS 13、14、15 真实输出覆盖率。未运行产品、读取宿主配置、触发授权或访问网络，未验证发布入口、包装器转参或现场行为。

## S5 嵌套容器复现

在上述抽取中，给三服务全关和仅首服务 HTTP 开启分别传入以下动态输出。末尾只给两个右花括号，缺外层闭合。

```text
<dictionary> {
  ExceptionsList : <array> {
    0 : <dictionary> {
  }
}
```

基线用临时内存队列记录实际调用，`-Onone` 和 `-O` 均通过原 447 案，但该输入分别误报 off 和 on，显式关闭均返回成功，分别写 0 和 1 次。修复后按上方命令复跑，两种服务状态各自的 inspect 均为 unknown，disable 均报错。每次只允许 18 次读，任何写入都会使测试失败。

数组元素含任一花括号即保守拒绝，不尝试解释其他容器类型。新增六组异常输入覆盖截断字典、截断数组、未知容器、单个左右花括号及完整嵌套字典，共 24 案。另 4 案以通配域名、网段和 IPv6 组成合法数组，全关读 off 且关闭成功零写，开启读 on 且只关首服务 HTTP 一次，读回 off 后成功。

## 首败、资源和边界

首次启动命令因临时目录清理使用 rm -rf 被环境拒绝，未进入编译，改为仅遍历本次 mktemp 目录清理。首次普通和优化 UT 均通过 442 例。随后加重复表头拒绝、读回漂移和动态失证与服务开启交叉，复跑如上。单案最多 41 条队列项，串行一次消费一条，结束必须为空。未测真实进程时延、峰值内存或平台输出兼容性。

清单按英文标准表头识别。scutil 接受完整非空字典，允许省略未设置的开关和标准 ExceptionsList，无法解释的字段、嵌套作用域或空字典保守报 unknown。PAC 校验 HTTP、HTTPS 或绝对 file URL 的结构，不访问目标。无跨命令原子性保证。S1/S2 的阶段、旧件和 S6 监听均为独立合成标签。S4 只证顶层分支和共享代码，GUI、菜单、CLI 宿主、monitor、G 首因、清理与退出时序、真实取消、合树类型检查和独立 QA 均未在此验证。

## 合树 S5 复核

原 447 案，补异常嵌套与合法数组后 475 案。QA 附加记录中另有两种输入原先被判 off，即 HTTPProxy 标量为未闭合的左括号，以及清单中服务名在两次查询间从单码位变成组合写法。按 S5 未知结构及清单漂移处理。非数组字段出现花括号一律保守拒绝，服务集合比较采用传给命令的 UTF-8 原字节，顺序变化不算换名。两种输入各覆盖服务开和关、预检与显式关闭，共增 8 案。两模式均为 unknown、零写。可能拒绝含字面花括号的非常规配置或仅编码形式变化的服务，需用户核对。真实命令输出未验。

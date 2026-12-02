# 配置编译

## F-0004

- feature: 生成地区 DNS、安全顶层模板及固定团队规则；此项限编译产物
- reach: config_compiler::compile_runtime_config(teamkey, None, options)，由 tunnel.start 与 subscription.apply 调用
- proof: cn/global bootstrap DNS 正确，无订阅以 MATCH,DIRECT 结尾；团队节点字段映射正确、IPv6 关闭、无 Geo 自动更新，全部保护域的 QUIC 拒绝先于固定出口路由，探针 DNS 走团队节点

## F-0005

- feature: 清洗个人静态订阅的顶层覆写与 provider；此项限代表性普通输入
- reach: config_compiler::compile_runtime_config(teamkey, Some(personal_yaml), options)
- proof: 个人节点/组及 MATCH 保留；mixed-port 与 proxy-providers 不输出、ipv6 保持 false、剥离计数正确；普通 YAML 语法错误拒绝，Debug 不含运行配置中的合成敏感值

## F-0006

- feature: 校验后原子激活配置；可使用无网络的校验程序替身检查文件事务
- reach: config_compiler::validate_and_atomic_write(binary, data_dir, target, yaml)
- proof: 校验成功才精确写入目标且 Unix 权限 0600；校验失败保留此前字节；替身证据不证明真实 mihomo 兼容性

## F-0024

- feature: 保留名碰撞消歧及保护规则清洗
- reach: config_compiler::compile_runtime_config，经 sanitize_personal_subscription 与 sanitize_personal_rule
- proof: 保留名与大小写重名确定性重命名并同步引用；保护域/探针规则和 RULE-SET 引用剥离，空组回退 REJECT，合法通配符/复合规则的目标列符合固定版本语法

## F-0025

- feature: 个人静态节点、健康检查及嵌套 YAML 的输入边界
- reach: config_compiler::compile_runtime_config，经 rebuild_personal_proxy、rebuild_personal_proxy_group
- proof: 非公网节点拒绝；仅允许规定组类型，非法健康检查 URL 与越界字段剥离；不输出 merge key 或自定义 tag，警告不含原始订阅敏感内容


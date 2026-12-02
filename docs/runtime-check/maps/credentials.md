# 团队凭证

## F-0001

- feature: 离线生成 Ed25519 签发密钥并保护输出文件
- reach: teamkey-gen keygen --private-out <临时私钥> --public-out <临时公钥>
- proof: 生成可解码的 32 字节私钥和公钥，stdout 公钥与文件一致；Unix 私钥为 0600，未传 --force 时拒绝覆盖并保留原内容

## F-0002

- feature: 签发加密签名团队凭证，文档 IP 仅限显式离线策略
- reach: teamkey-gen issue --private-key <合成私钥> --output <临时容器> 及团队字段，可加 --allow-doc-ips
- proof: 默认策略拒绝文档 IP 且不写输出；离线策略生成 v=1、nonce、ciphertext、signature 容器且 Unix 权限为 0600

## F-0003

- feature: 验签解密并输出脱敏元数据
- reach: teamkey-gen verify --public-key-file <合成公钥> --input <临时容器> --allow-doc-ips
- proof: 摘要的成员、DNS profile、出口与探针主机符合签发夹具且无 UUID、Reality 字段或 probe query token；错误公钥与缺字段容器被拒绝，无成功摘要


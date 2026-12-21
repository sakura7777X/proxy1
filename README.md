# SB6 —— sing-box 六协议一键脚本

单文件 `sb6.sh`：在一台 VPS 上安装并管理六个直连协议，**不需要域名，不依赖 Cloudflare**。
Bash 启动内嵌的 Python 3 标准库代码；核心固定为官方 sing-box 1.14.9 并校验 SHA-256；不执行任何远程脚本。

[![CI](https://github.com/sakura7777X/porxy1/actions/workflows/ci.yml/badge.svg)](https://github.com/sakura7777X/porxy1/actions/workflows/ci.yml)

| 协议 | 默认端口 | 证书 | 说明 |
|---|---|---|---|
| VLESS + Reality + Vision | TCP 443 | 不需要 | 借用第三方站点握手，主力直连 |
| Hysteria2 | UDP 443 | 自签或域名证书 | QUIC，弱网/丢包线路 |
| TUIC v5 | UDP 8443 | 同上 | QUIC，BBR |
| VLESS + WebSocket + TLS | TCP 8443 | 同上 | 传统组合，直连，不套 CDN |
| Trojan + TLS | TCP 2053 | 同上 | 传统组合 |
| AnyTLS + TLS | TCP 2083 | 同上 | 标准 AnyTLS（不叠加 Reality，原因见下） |

## 快速开始

系统要求：Debian 12+ 或 Ubuntu 22.04+，systemd，amd64 / arm64，root 权限，公网 IP。
需要 `python3`（云镜像一般自带；没有就 `apt-get install -y python3 ca-certificates`）。

```bash
curl -fsSLO https://raw.githubusercontent.com/sakura7777X/porxy1/main/sb6.sh
sudo bash sb6.sh install        # 交互式：三个问题，全部回车即默认值
# 或者完全不问：sudo bash sb6.sh install -y
```

安装结束会直接打印六条分享链接和需要放行的端口。之后：

```bash
sudo sb6 links      # 再看一次分享链接
sudo sb6 status     # 服务、端口、证书状态
sudo sb6 help       # 全部命令
```

**防火墙需要你自己放行**（云厂商安全组 + 主机防火墙两处），脚本不会改防火墙：TCP 443 / 8443 / 2053 / 2083，UDP 443 / 8443。

## 证书：默认自签，有域名再升级

五个需要证书的协议共用一张证书，两种模式随时互相切换：

| | 自签模式（默认） | 域名模式 |
|---|---|---|
| 前提 | 无 | 一个 A/AAAA 记录**直接**指向本机的域名（不开 CDN 代理），TCP 80 可从公网访问 |
| 证书 | 本机生成，SNI 伪装成 `www.bing.com`，长期不变 | Let's Encrypt，sing-box 内置 ACME（HTTP-01）自动签发续期 |
| 客户端校验 | 固定证书指纹（pin）；不支持 pin 的客户端退回“跳过校验” | 严格校验，链接里没有任何跳过参数 |
| 开启方式 | `install` 时域名留空 | `install --domain 你的域名`，或装好后 `sudo sb6 domain 你的域名` |

自签模式下导出的内容：`sing-box.json` 用 `certificate_public_key_sha256`、`mihomo.yaml` 用 `fingerprint` 固定证书，都**不关闭校验**；
分享链接同时带指纹（`pinSHA256` / `pcs`）和跳过校验参数，由客户端取它认识的那个。只认“跳过校验”的客户端不验证签发者：
流量仍加密、仍需密码，但理论上存在中间人风险——介意就用域名模式。Reality 不用证书，不受影响。

## 客户端

文件在 `/etc/sb6/exports/`（仅 root 可读，用 SSH/SFTP 取回）：

| 文件 | 用途 |
|---|---|
| `links.txt` | 六条分享链接，整份复制后“从剪贴板导入” |
| `sing-box.json` | sing-box 1.13+ 配置，本地 SOCKS/HTTP 代理 `127.0.0.1:2080`，自动测速 + 手动选择 |
| `mihomo.yaml` | mihomo (Clash Meta) 配置，本地混合代理 `127.0.0.1:7890`；也可只复制 `proxies` 段 |
| `README.txt` | 当前证书模式与指纹说明 |

## 管理命令

```text
sudo sb6 status | links | ports | check | logs [-n 行数]
sudo sb6 start | stop | restart
sudo sb6 export                          重新生成客户端文件

sudo sb6 port <协议> <端口>              改端口（端口被封时最常用），例: sb6 port hy2 8443
sudo sb6 enable|disable <协议>           启用/停用某个协议
sudo sb6 reality <域名[,域名...]>        更换 Reality 握手域名（逐个探测）
sudo sb6 domain <域名|none> [--email]    切换 域名证书 / 自签证书
sudo sb6 rotate [协议|cert|all]          重新生成凭据，旧凭据立即失效

sudo bash 新版sb6.sh upgrade             升级核心与脚本，保留凭据
sudo sb6 uninstall                       停止并取消自启，保留数据
sudo sb6 uninstall --purge               删除 SB6 的全部文件与专用账户
协议名: reality hy2 tuic ws trojan anytls
```

所有“调整”类命令都是事务式的：先用官方核心 `check` 新配置，再落盘重启；启动失败自动回滚到原配置。

## 相对旧版（SB5 0.1）改了什么、为什么

| 旧 | 新 | 原因 |
|---|---|---|
| WireGuard | TUIC v5 | 按需求替换 |
| VMess + WS + TLS + Cloudflare CDN | VLESS + WS + TLS 直连 | 不再套 CDN；整个脚本不再需要 CF 账号、Token、域名 |
| AnyTLS + Reality | AnyTLS + TLS | 见下 |
| — | Trojan + TLS | 新增 |
| 域名 + CF Token + ACME DNS-01 是安装前提 | 无域名即可装全套；域名是可选升级 | Hy2/TUIC/Trojan 等只要求“有证书”，不要求公共 CA |
| 握手域名探测失败只报“失败” | 分类提示 + 多候选依次尝试 | 区分“目标不支持 TLS 1.3”与“本机出口被代理/拦截” |

**为什么去掉 AnyTLS 的 Reality：** 这个组合只有 sing-box 自己的客户端能连。mihomo 官方文档明确写着
“不支持 AnyTLS+Reality，将来也不会支持”；husi 的文档称它“也许只是协议实现与 sing-box 结合的意外产物”，
AnyTLS 作者没有背书；AnyTLS 官方 URI 也没有 Reality 字段，所以连分享链接都生成不了。
Reality 的价值（免证书、借用真实站点握手）已经由 VLESS + Reality + Vision 提供，没必要再占一个只有单一客户端可用的端口。
换成标准 TLS 之后，AnyTLS 可以用官方 URI 分享，sing-box 与 mihomo 都能直接连（CI 实测）。

## 验证到什么程度

每次提交由 [GitHub Actions](https://github.com/sakura7777X/porxy1/actions/workflows/ci.yml) 在真实系统上执行，不是 mock：

- **真机安装**：Ubuntu 22.04 / 24.04（amd64）、Ubuntu 24.04（arm64）、Debian 12 / 13（systemd 容器，`/tmp` 为 noexec）。
  三种安装方式（交互式伪终端、`-y`、设置文件）→ 六协议逐一传输**真实 TCP 与 UDP 流量**（客户端：sing-box 1.14.9 与 mihomo 1.19.35）
  → 改端口 / 启停协议 / 轮换凭据 / 换握手域名 / 升级 / 卸载 / purge，并检查属主权限、非 root 运行、capability、失败不留残留。
- **域名模式**：对 Let's Encrypt 官方测试 CA（Pebble）走完整 ACME HTTP-01 签发，客户端按系统信任库严格校验证书链与域名。
- **离线检查**：设置校验、官方核心 `check`、证书指纹与 openssl 交叉核对、链接字段、探测分类、配置变更回滚。

**没有验证、请自行确认的部分：**

- 真实 Let's Encrypt + 真实域名的签发与到期续期（CI 用的是同协议的测试 CA）。
- 第三方图形客户端（Shadowrocket、v2rayN/NG、NekoBox、Hiddify、Stash 等）对分享链接的导入——只按各自的官方 URI 文档/源码生成，未逐个实测。
- 跨境线路上的实际可用性与抗封锁效果；任何脚本都保证不了这一点。
- 重启后自启（已 `enable`，未做重启测试）、长时间运行稳定性。

细节、排错和安全设计见 [使用说明](sb6-guide.md)。

## 许可

[GNU GPL v3](LICENSE)。sing-box 是独立的上游项目，适用其自身许可证。

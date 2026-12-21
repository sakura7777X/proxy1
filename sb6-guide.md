# SB6 使用说明

版本 0.3.0，固定核心：官方 sing-box 1.14.9。概览与快速开始见 [README](README.md)，这里是细节。

## 1. 安装前

1. **系统**：Debian 12+ 或 Ubuntu 22.04+，systemd，amd64 / arm64，root。其他 systemd 发行版可加 `--skip-os-check` 自行尝试（未验证）。
   不支持容器内无 systemd 的环境、OpenRC、端口映射型 NAT 小鸡。
2. **端口**：默认 TCP 443 / 8443 / 2053 / 2083 与 UDP 443 / 8443 必须空闲。脚本发现占用会直接退出，
   不会停掉你的 Nginx 或别的服务；要么先腾端口，要么用设置文件换端口（见 §3）。
3. **防火墙**：在云厂商安全组和主机防火墙（ufw / firewalld / nftables）里放行上述端口并保留 SSH。脚本不碰防火墙。
4. **域名（可选）**：没有就跳过。有的话，A/AAAA 记录必须**直接**解析到本机——Cloudflare 用户把小云朵关掉（仅 DNS）；
   并且 TCP 80 要能从公网访问（签发和每次续期都要用）。
5. 机器能访问 GitHub（下载核心）和你选的 Reality 握手域名。

脚本只需要 `python3`（3.8+，CI 覆盖 3.10–3.13）和系统自带的 `systemctl` / `useradd`，不需要 curl、openssl、jq。

## 2. 安装时发生了什么

`sudo bash sb6.sh install` 按顺序做这些事，**前六步都不改动系统**：

1. 检查没有已存在的 SB6 路径/账户（有就拒绝覆盖）。
2. 探测公网 IP：先看本机出口网卡；网卡是内网地址（AWS / GCP / Oracle 等）时再问公共回显服务。交互模式下你可以改。
3. 域名模式下确认域名确实解析到本机。
4. 依次探测 Reality 握手域名，用第一个通过的（§5）。
5. 确认端口空闲。
6. 从 GitHub 官方 Release 下载 sing-box 1.14.9，核对脚本内置的 SHA-256，通过后才执行它：生成各协议凭据、Reality 密钥、
   自签证书，再用官方核心 `check` 服务端与客户端配置。
7. 创建专用系统用户 `sb6svc`、写入文件、注册并启动 `sb6.service`，确认端口起来、证书在线。
8. 打印端口清单和六条分享链接。

第 7 步中途失败会把本次创建的文件、账户、服务全部清掉，不留半截安装。

安装后的文件：

| 路径 | 内容 | 权限 |
|---|---|---|
| `/usr/local/sbin/sb6` | 管理命令（就是 `sb6.sh` 本身） | root 755 |
| `/usr/local/libexec/sb6/sing-box` | 官方核心 | root 755 |
| `/etc/sb6/config.json` | 服务端配置（含凭据） | root:sb6svc 640 |
| `/etc/sb6/state.json` | 全部凭据与设置，重新生成配置的唯一来源 | root 600 |
| `/etc/sb6/exports/` | 客户端文件 | root 700 / 600 |
| `/var/lib/sb6/` | 域名模式下的 ACME 账户与证书 | sb6svc 700 |
| `/etc/systemd/system/sb6.service` | 服务单元 | root 644 |

## 3. 三种安装方式

```bash
sudo bash sb6.sh install                 # 交互式：IP、域名（可空）、握手域名
sudo bash sb6.sh install -y              # 全默认，不提问
sudo bash sb6.sh install -y --domain d.example.com --email you@example.com
sudo bash sb6.sh install --settings /root/sb6-settings.json
```

命令行参数：`--ip`、`--domain`、`--email`、`--reality-host a.com,b.com`、
`--core-archive 本地核心包`（机器连不上 GitHub 时，自己下载
`sing-box-1.14.9-linux-amd64.tar.gz` 传上去，仍会校验 SHA-256）、
`--skip-reality-probe`、`--skip-dns-check`、`--skip-os-check`。

设置文件必须 root 所有、权限 600。所有键都可省略：

```json
{
  "server_ip": "198.51.100.7",
  "domain": "",
  "email": "",
  "reality_host": ["www.microsoft.com", "www.apple.com"],
  "tls_sni": "www.bing.com",
  "protocols": ["reality", "hy2", "tuic", "ws", "trojan", "anytls"],
  "ports": {"reality": 443, "hy2": 443, "tuic": 8443, "ws": 8443, "trojan": 2053, "anytls": 2083},
  "name": "SB6"
}
```

| 键 | 含义 | 省略时 |
|---|---|---|
| `server_ip` | 客户端连接的公网 IP（v4 或 v6） | 自动探测 |
| `domain` / `email` | 域名模式及 ACME 联系邮箱 | 自签模式 |
| `reality_host` | 握手域名，字符串或列表（按顺序探测） | 内置三个候选 |
| `tls_sni` | 自签证书的伪装域名（也是客户端发送的 SNI） | `www.bing.com` |
| `protocols` | 启用哪些协议 | 全部六个 |
| `ports` | 各协议端口；TCP 四个互不相同，UDP 两个互不相同 | 默认端口 |
| `name` | 节点名前缀（多台机器时区分） | `SB6` |
| `ipv6_egress` | 本机是否有可用 IPv6 出站 | 自动探测；无则服务端拒绝 IPv6 目标 |
| `listen` | `::`（双栈）或 `0.0.0.0` | 自动探测 |
| `acme_ca` | 进阶：自定义 ACME 目录地址（如 Let's Encrypt staging） | `letsencrypt` |

## 4. 客户端

### 4.1 三份导出文件

- **`links.txt`**：`vless://`（Reality）、`hysteria2://`、`tuic://`、`vless://`（WS）、`trojan://`、`anytls://`。
  Hysteria2 与 AnyTLS 按各自官方 URI 规范生成；其余是社区通行格式。
- **`sing-box.json`**：完整客户端配置，六个出站 + `auto`（自动测速）+ `proxy`（手动选择），入站是本地 `127.0.0.1:2080` 混合代理。
  它**不是**手机全局 TUN 配置；手机上请用分享链接导入图形客户端。
- **`mihomo.yaml`**：完整配置（本地 `127.0.0.1:7890`），也可以只把 `proxies:` 段贴进你现有的配置。

改端口、启停协议、轮换凭据、切换证书模式之后，这三份文件会自动重写，客户端需要重新导入。

### 4.2 自签模式下客户端怎么校验证书

| 客户端内核 | 用什么 | 校验方式 | 实测 |
|---|---|---|---|
| sing-box 1.13+ | `sing-box.json` | 公钥指纹 `certificate_public_key_sha256` | CI：指纹正确可连、指纹错误被拒、去掉指纹且不跳过校验被拒 |
| mihomo | `mihomo.yaml` | 证书指纹 `fingerprint` | CI：同上 |
| Hysteria2 官方 / 兼容其 URI 的客户端 | `links.txt` | `insecure=1` + `pinSHA256` | 未实测 |
| Xray 系（v2rayN、v2rayNG 等） | `links.txt` | `pcs`（Xray 的 `pinnedPeerCertSha256`） | 未实测 |
| 只认 `allowInsecure` / `insecure` 的客户端 | `links.txt` | 跳过校验 | 未实测 |

说明：

- Xray 自 26.2.6 起移除了 `allowInsecure`，改用证书指纹；v2rayN 的分享链接用 `pcs` 传指纹，所以链接里两种参数都带上，各取所需。
- AnyTLS 官方 URI 只有 `sni` 和 `insecure` 两个参数，没有指纹字段，所以 AnyTLS 链接在自签模式下只能是 `insecure=1`；
  要 pin 请用 `sing-box.json` 或 `mihomo.yaml`。
- **Shadowrocket 等图形客户端没有逐个实测。** 导入后若连不上，先在节点设置里确认“允许不安全 / 跳过证书验证”是否已打开；
  还不行就换域名模式，那样不依赖任何客户端的自签处理逻辑。
- 证书指纹写在 `/etc/sb6/exports/README.txt` 里；`sudo sb6 rotate cert` 会换证书，换完必须重新导入。

## 5. Reality 握手域名

要求：公信证书、支持 TLS 1.3，最好支持 HTTP/2，且从这台 VPS 访问顺畅。不要填你自己的域名。
可以给多个候选（逗号分隔），脚本按顺序探测，用第一个通过的：

```bash
sudo sb6 reality www.microsoft.com,www.apple.com
```

探测失败会按原因分类，而不是笼统地说“不可用”：

| 现象 | 结论 | 怎么办 |
|---|---|---|
| 域名解析失败 | 拼写或本机 DNS 问题 | 检查域名 / DNS |
| 连不上 443 | 出站被拦或目标不通 | 检查出站防火墙，或换域名 |
| 连接被重置 / 收到非 TLS 数据 | **本机出口被代理、透明网关或防火墙接管**，不是目标站点的问题 | 恢复直连出口；检查 `http_proxy`、透明代理 |
| 证书校验失败 | 目标证书不可信，或被中间人替换 | 换域名 |
| 不支持 TLS 1.3 | 目标站点不合适 | 换域名 |

如果所有候选都是“被重置 / 非 TLS 数据”，脚本会直接告诉你问题在本机出口。确认 sing-box 运行时出口正常的话，
可以用 `--skip-reality-probe` 跳过探测。探测通过只说明握手目标可用，不是抗识别保证。

## 6. 域名模式

```bash
sudo sb6 domain proxy.example.com --email you@example.com   # 切到域名模式
sudo sb6 domain none                                        # 切回自签
```

- 证书由 sing-box 内置 ACME 向 Let's Encrypt 申请（HTTP-01），存放在 `/var/lib/sb6/acme`，到期前自动续期。
  **签发和每次续期都需要 TCP 80 可从公网访问**；平时 80 端口不常驻监听。
- 首次签发通常几十秒；安装程序最多等 3 分钟。超时不用重装：`sudo sb6 status` 会显示证书是否就绪，`sudo sb6 logs` 看原因。
  证书没下来之前，Reality 照常可用。
- 域名模式下五个证书协议的服务器地址是域名（以后换机器只改解析即可），Reality 仍连 IP。链接里不再有任何跳过校验或指纹参数。
- 不使用 DNS-01，所以不需要任何 DNS 服务商的 API Token。

## 7. 日常运维

```bash
sudo sb6 port hy2 8443        # 某个端口被封：换端口后重新导入客户端
sudo sb6 disable tuic         # 机房封 UDP：停掉用不上的协议
sudo sb6 rotate trojan        # 某个节点泄露：只换它的凭据
sudo sb6 rotate               # 全部凭据 + 自签证书一起换
sudo sb6 logs -n 200
```

- 这些命令先校验再生效，新配置起不来会自动回滚并告诉你，原服务不受影响。
- **升级**：下载新版 `sb6.sh` 后运行 `sudo bash sb6.sh upgrade`。它会下载脚本内置版本的核心、校验、替换核心与单元文件，
  凭据端口不变；失败回滚到旧核心。核心版本固定在脚本里，不会自动更新，也不会拉 `latest`。
- `state.json` 是唯一事实来源。不要手改 `config.json`，下次任何调整命令都会按 `state.json` 重新生成它。

## 8. 排错

| 现象 | 排查 |
|---|---|
| 全部连不上 | 安全组和主机防火墙是否都放行了；`sudo sb6 status` 看服务是否 active |
| 只有 Hy2 / TUIC 连不上 | UDP 没放行，或线路封 UDP：`sudo sb6 port hy2 <其他端口>` 试试，不行就 `disable` |
| Reality 突然不通 | 握手域名在你机房不可达或被改：`sudo sb6 reality 新域名` |
| 自签模式下某客户端 TLS 报错 | 见 §4.2；确认该客户端打开了跳过校验或识别了指纹 |
| 域名模式证书一直没下来 | 域名是否直连解析到本机、TCP 80 是否从公网可达、`sudo sb6 logs` |
| 安装时报端口被占用 | `ss -ltnup` 找占用者；或用设置文件改端口 |
| 安装时握手域名全部“被重置” | 本机出口不是直连，见 §5 |
| 能连上但访问不了内网地址 | 设计如此：服务端拒绝回环、内网、云元数据地址和本机公网 IP |

## 9. 安全设计

- 固定核心版本 + SHA-256 校验后才执行；不使用 `curl | bash`、不 `eval`、不拉取远程脚本、不自动更新。
- 每个协议独立凭据（Reality 独立密钥对，WS 路径独立随机）；未启用的协议也预生成独立凭据。
- 核心以专用非 root 用户 `sb6svc` 运行，只保留 `CAP_NET_BIND_SERVICE`；systemd 单元启用
  `NoNewPrivileges`、`ProtectSystem=strict`、`ProtectHome`、`PrivateTmp`、`PrivateDevices` 等加固
  （`systemd-analyze security` 评分约 3.0）。服务进程读不到 `state.json` 和导出目录。
- 导出目录仅 root 可读；没有明文 HTTP 订阅、没有任何第三方推送。
- 服务端先解析域名再判断目标地址，拒绝回环、RFC1918、链路本地/云元数据（169.254.0.0/16）、组播等网段以及本机公网 IP。
- 拒绝覆盖已有安装；设置文件要求 root:600；所有写入都是原子替换并拒绝符号链接。
- 卸载只删 SB6 自己的固定路径和专用账户：不通配、不清防火墙、不杀同名进程、不动家目录。
- 不修改防火墙、sysctl、DNS、SSH、cron，也不替你开 BBR。

诚实的边界：自签模式下只认“跳过校验”的客户端存在中间人风险（§4.2）；域名模式的 ACME 数据对服务用户可写（续期所需）。

## 10. 设计取舍与依据

- **AnyTLS 不再叠加 Reality**：只有 sing-box 客户端支持这个组合。
  [mihomo 文档](https://wiki.metacubex.one/en/config/proxies/anytls/)：“Mihomo does not support AnyTLS+Reality, and will not support this combination in the future”；
  [husi 文档](https://github.com/xchacha20-poly1305/husi/wiki/代理协议)认为它“也许只是协议实现与 sing-box 结合的意外产物”；
  [AnyTLS URI 规范](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)没有 Reality 字段。Reality 的能力保留在 VLESS 上。
- **默认自签 + 指纹，而不是强制域名**：Hysteria2 / TUIC / Trojan 只要求服务端有证书，不要求公共 CA。
  sing-box 1.13 起客户端支持 [`certificate_public_key_sha256`](https://sing-box.sagernet.org/configuration/shared/tls/)，可以在不信任签发者的前提下固定证书。
- **域名模式只用 HTTP-01**：默认 TCP 443 给了 Reality（握手目标本来就在 443，最自然），TLS-ALPN-01 用不了；
  DNS-01 需要 DNS 服务商 Token，与“不依赖 CF”相悖。
- **TCP 证书协议最低 TLS 1.3**：TLS 1.3 的证书在加密后传输，旁路观察者看不到那张自签证书。
- **自动测速分组**：六个节点在 sing-box / mihomo 配置里自带 url-test，某个协议被干扰时自动切换。

没有做的事，以及原因：

- **Let's Encrypt IP 证书（免域名的严格校验）**：sing-box 1.14 的 ACME 文档写明域名为 IP 时自动使用 `shortlived` profile，
  [源码](https://github.com/SagerNet/sing-box/blob/v1.14.9/service/acme/service.go)也是这么实现的，所以核心层面可行。
  但 IP 证书有效期只有约 160 小时（几天就要续一次，强依赖 TCP 80）、各客户端在“无 SNI + IP SAN”下的行为未知，
  未经真机验证前不放进安装流程。
- 端口跳跃、Salamander 混淆、多用户、流量统计、订阅服务、手机 TUN 配置、WARP 出站、BBR/sysctl 调优：都不在这个脚本的范围内。

## 11. 验证矩阵

CI 配置见 [.github/workflows/ci.yml](.github/workflows/ci.yml)，测试代码在 [tests/](tests/)。

| 项目 | 环境 | 方式 |
|---|---|---|
| 设置校验、配置生成、官方核心 `check`、指纹、链接、探测分类、回滚逻辑 | Ubuntu 24.04 | `tests/test_offline.py` |
| 六协议 TCP + UDP、指纹开/关、错误凭据必须失败、回环目标必须被拒 | Ubuntu 24.04，全回环 | `tests/e2e_local.py`（sing-box 与 mihomo 客户端） |
| 安装（交互 / `-y` / 设置文件）、权限、非 root、真实流量、全部管理命令、升级、卸载 | Ubuntu 22.04 / 24.04 amd64，Ubuntu 24.04 arm64，Debian 12 / 13（systemd 容器） | `tests/ci_live.py` |
| 域名模式 ACME HTTP-01 签发 + 严格校验 + 模式切换 | 同上 | `tests/ci_live.py` 的 H 段，CA 为 Pebble |

真机测试里客户端和服务端在同一台机器（客户端配置取自真实导出文件，只把服务器地址换成 `127.0.0.1`），
代理出去的目标是真实公网站点，Reality 握手目标是真实站点。

**仍未验证**（请当作未知）：真实 Let's Encrypt 签发与续期；跨境线路表现；Shadowrocket / v2rayN / NekoBox 等图形客户端的链接导入；
重启后的自启；长期运行。在自己的测试机上确认之前，不要把它当作生产保证。

本地跑测试：

```bash
python3 tests/test_offline.py     # 任意系统（Linux / Windows），首次会下载核心
python3 tests/e2e_local.py        # 同上
sudo python3 tests/ci_live.py     # 只在一次性的 Linux 测试机上跑：会真实安装并最终 purge
```

## 12. 从 SB5 0.1 迁移

SB6 使用全新的路径（`/etc/sb6`、`sb6.service`、用户 `sb6svc`），不读取也不转换 SB5 的数据，凭据全部重新生成。
两者默认端口有重叠，不能同时运行：

```bash
sudo sb5 uninstall --purge       # 先彻底卸载旧版（会删除旧凭据）
sudo bash sb6.sh install
```

旧版的 Cloudflare DNS 记录、API Token 都不再需要，可以在 CF 后台自行删除。

## 13. 参考

- [sing-box 1.14.9 Release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.9) ·
  [TLS 字段](https://sing-box.sagernet.org/configuration/shared/tls/) ·
  [ACME 证书提供者](https://sing-box.sagernet.org/configuration/shared/certificate-provider/acme/)
- [Hysteria2 URI 规范](https://v2.hysteria.network/docs/developers/URI-Scheme/) ·
  [AnyTLS URI 规范](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)
- [v2rayN 关于移除 allowInsecure 的说明](https://github.com/2dust/v2rayN/discussions/9460)
- [mihomo 配置示例](https://github.com/MetaCubeX/mihomo/blob/Meta/docs/config.yaml)
- [Pebble（ACME 测试 CA）](https://github.com/letsencrypt/pebble)

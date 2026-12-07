# fixed-egress-github-gateway

一个单文件 Python 网关：把你的 GitHub 流量固定到一个出口 IP，同时让 Personal Access Token **永远不下发到客户端**。

一个端口（默认 `8787`）同时提供两种能力：

| 能力 | 路径 | 用途 |
|---|---|---|
| HTTP CONNECT 代理 | `CONNECT github.com:443` | `git clone/push/pull`、任何走代理的 GitHub 流量 |
| GitHub REST 网关 | `GET/POST /__gh/<account>/<api-path>` | 不走 git 协议也能调 GitHub API，token 由服务端注入 |

---

## 为什么需要它

三个真实问题，单独出现都还好，凑一起就很难受：

1. **GitHub 对出口 IP 敏感**。同一个账号今天从上海、明天从洛杉矶登录，容易被判为异常或账号共享，反复触发验证甚至封禁。把出口固定成一台 VPS，GitHub 看到的永远是同一个 IP。
2. **本地网络出口不稳定**。家宽公网 IP 会漂、移动网络到处跳，长连接和登录态都跟着遭殃。
3. **token 到处复制**。多台机器、多个脚本各存一份 PAT，任何一台泄露就是账号泄露。放在网关上，客户端只拿一个网关密钥，PAT 只存在服务器磁盘（`0600`），任何接口都读不回明文。

它刻意做窄：**只代理 GitHub 域名**，不是通用翻墙代理；也不是 OAuth 服务端，只管一层「固定出口 + token 注入」。

---

## 架构

```
                ┌─────────────── client ───────────────┐
                │  git / curl / ghx / your script      │
                └───────────┬──────────────────────────┘
                            │  proxy auth: Basic u:<gateway-key>
                            │  or header X-GW-Key
                            ▼
                 ┌──────────────────────────┐
                 │  gateway                 │
                 │  127.0.0.1:8787          │
                 │  ├ CONNECT → allowlist   │
                 │  └ /__gh/<acct>/<path>   │
                 └───────────┬──────────────┘
                             │  token injected here (never leaves this box)
                             ▼
                    api.github.com / github.com
                             │
                   egress IP = your VPS IP
```

两种用法：

```
git ──CONNECT──> gateway:8787 ──> github.com:443          (fixed egress)
curl ──HTTP────> gateway:8787/__gh/main/user ──> api.github.com/user   (token injected)
```

如果客户端在国内、直连 VPS 太慢，可以再套一层本地代理，见 [两跳桥](#两跳桥本机代理加速)。

---

## 快速开始

### 1. 服务器

只需要 Python 3.8+ 标准库，**没有第三方依赖**。

```bash
mkdir -p /opt/github-gateway/{src,out,log}
cp src/gateway.py /opt/github-gateway/src/

# 网关密钥：至少 43 字符随机串，客户端和它对称
python3 -c "import secrets;print(secrets.token_urlsafe(32))"

cp config.example.json   /opt/github-gateway/config.json
cp accounts.example.json /opt/github-gateway/accounts.json
chmod 600 /opt/github-gateway/config.json /opt/github-gateway/accounts.json
```

编辑 `config.json` 填 `key`；编辑 `accounts.json` 填真实 PAT 和 login。

### 2. systemd

```bash
cp deploy/github-gateway.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now github-gateway
systemctl status github-gateway
ss -lntp | grep 8787
```

### 3. 自检

```bash
KEY='<your gateway key>'
curl -s      -H "X-GW-Key: $KEY" http://127.0.0.1:8787/__gh/_status | jq .
curl -s      -H "X-GW-Key: $KEY" http://127.0.0.1:8787/__gh/_ping   | jq .   # 出口 IP
curl --proxy "http://u:$KEY@127.0.0.1:8787" https://api.github.com/zen
```

`_status` 返回账号列表（只有 login 和 `has_token`，不含 token）、限速、allowlist。
`_ping` 返回网关真实出口 IP。

### 4. 客户端接 git

```bash
PROXY="http://u:<gateway-key>@<gateway-host>:8787"

git config --global http.https://github.com.proxy           "$PROXY"
git config --global http.https://api.github.com.proxy       "$PROXY"
git config --global http.https://codeload.github.com.proxy  "$PROXY"

git clone https://github.com/octocat/Hello-World
```

或者只对单个仓库生效（更干净，不污染全局配置）：

```bash
git -c http.proxy="$PROXY" clone https://github.com/you/repo
```

> 代理 URL 里带的是**网关密钥**，不是你 GitHub 的 PAT。PAT 从未离开服务器。

---

## 配置项

`config.json`（全部有默认值，可只写要改的）：

| 字段 | 默认 | 说明 |
|---|---|---|
| `listen` | `"0.0.0.0"` | 绑定地址。只想本地用就写 `127.0.0.1` |
| `port` | `8787` | 监听端口 |
| `key` | — | **必填**。网关密钥，客户端用它做 Basic 密码或 `X-GW-Key` |
| `egress_ip` | `""` | 出口 IP，仅用于 `_status` 显示；留空则显示空 |
| `allow_suffix` | GitHub 域列表 | CONNECT / HTTP 转发的主机白名单，按标签边界匹配 |
| `allow_ports` | `[443, 80]` | 允许的端口。`CONNECT host:22`、`http://host:8080` 会被 403 |
| `rate` / `burst` | `10` / `30` | 令牌桶限速（每账号维度） |
| `idle_timeout` | `300` | CONNECT 隧道空闲多少秒后断开 |
| `log_max_bytes` | `10485760` | `access.log` 轮转到 `.1` 的阈值 |
| `max_body_bytes` | `134217728` | 请求体上限（128 MiB） |
| `max_response_bytes` | `268435456` | 上游响应上限（256 MiB） |
| `max_connections` | `200` | 同时处理的连接数上限，超了直接关 |
| `request_timeout` | `30` | 请求头阶段读超时（slowloris 防护）；隧道建立后由 `idle_timeout` 管 |

`accounts.json`：

```json
{
  "main":     { "token": "ghp_xxx", "user": "your-login" },
  "work":     { "token": "ghp_yyy", "user": "another-login" }
}
```

账号名只用于 `/__gh/<name>/...` 选 token；**不存在的账号返回 404**，不会回落到 `main`。

---

## API 网关

`/__gh/<account>/<github-api-path>`，`<api-path>` 就是 `api.github.com` 后面的原路径：

```bash
KEY=<gateway-key>; G=http://<gateway-host>:8787

curl -s -H "X-GW-Key: $KEY" -H 'Content-Type: application/json' \
     -d '{"message":"x"}' "$G/__gh/main/repos/you/repo/issues"
```

同一个 GitHub API 的响应原样透传（含状态码），`Authorization` 由网关注入，客户端**不应该**再带 GitHub token。

内置端点（同样需要密钥）：

- `/__gh/_status` — 账号列表、限速、allowlist、出口 IP
- `/__gh/_ping` — 出口自检（会真的去请求一个外部 IP 查询服务）

---

## 两跳桥：本机代理加速

有些网络直连 VPS 很慢，而客户端只能配**一个**代理——`git` 和 `curl` 都没有「代理A→代理B」语法。

`clients/gh_bridge.py` 在本地监听一个普通 HTTP 代理端口，收到 CONNECT 后先经**本机代理**连到**网关**，再在隧道里对网关发第二个 CONNECT：

```
git ──CONNECT──> 127.0.0.1:18787 ──[local proxy 7897]──> <gateway-host>:8787 ──> github.com
```

```bash
# 只测两段链路，exit 0/1
python3 clients/gh_bridge.py --check --gateway <gateway-host>:8787 --key <gateway-key>

# 前台 / 后台
python3 clients/gh_bridge.py --gateway <gateway-host>:8787 --key <gateway-key>
python3 clients/gh_bridge.py --gateway <gateway-host>:8787 --key <gateway-key> --daemon

# 客户端只认本地端口，不需要任何认证
git -c http.proxy=http://127.0.0.1:18787 clone https://github.com/you/repo
```

不指定 `--via` 时会自动探测常见本机代理端口（7897 / 7890 / 10809 / 1080 / 8889 / 8080）。

---

## 安全模型

**认证**：唯一凭据是 `key`。三种传法等价——`X-GW-Key`、`Proxy-Authorization: Basic u:<key>`（用户名忽略）、`Authorization: Bearer <key>`。比较用 `hmac.compare_digest`（常量时间）。

**限制面**：

- 主机白名单按**标签边界**匹配，`github.com.evil.com`、`evilgithub.com`、`.github.com` 全部拒绝
- 端口白名单，必须显式配置（默认 443/80）
- 请求体 / 响应 / 并发 / 请求头超时全部有上限
- 每请求令牌桶限速

**明确不做的事**：

- 不做通用代理（只放 GitHub 域）
- 不提供账号体系 / 权限分级（一把钥匙，谁拿到谁能用）
- 不缓存、不改写 API 响应

**已知限制**（有意不做，或还没做）：

1. **明文 HTTP**。网关本身不终结 TLS，`key` 在客户端到服务器这一段是明文的。要么只在内网/隧道里用（如 Cloudflare Tunnel、WireGuard、SSH 端口转发），要么前面套 `socat OPENSSL-LISTEN` 之类。
2. **单密钥**。网关密钥、代理密码、面板密码是同一个东西，泄露没有分级止损空间。
3. **没有源 IP 白名单**，绑定 `0.0.0.0` 时对全网可连。
4. **不校验 GitHub token 的 scope**，token 权限有多大，网关就能做多大的事。

安全审计记录与修复历史见 [SECURITY.md](SECURITY.md)。

---

## 客户端脚本

| 脚本 | 位置 | 说明 |
|---|---|---|
| `ghx` | `clients/ghx` | 服务器侧 CLI 封装（status / whoami / api / git 代理），从 `out/gateway.key` 读密钥 |
| `gh_bridge.py` | `clients/gh_bridge.py` | 两跳 CONNECT 桥，零依赖，可独立用于任何「本地代理 + 远端代理」场景 |

---

## 部署形态建议

- **最小可用**：VPS 直接绑 `0.0.0.0:8787` + 强密钥 + `allow_ports`
- **稳妥**：只绑 `127.0.0.1:8787`，对外用 Cloudflare Tunnel（`deploy/cloudflared.service`）或 SSH 隧道
- **多账号**：`accounts.json` 里加槽位，客户端用 `/__gh/<name>/...` 指定；不存在就 404，不会串号

日志：`out/access.log` 为 JSONL（`kind=connect|http|api|start|drop`），超 `log_max_bytes` 轮转一次。

---

## License

MIT

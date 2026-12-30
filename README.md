# ssr-proxy

把订阅变成单进程的本机 HTTP/SOCKS 代理。程序自己实现 AnyTLS 客户端与代理入口，
不再依赖 mihomo 或其他外部内核。

## 功能

- 拉取 SSR 与 AnyTLS 混合订阅（兼容当前订阅链接格式）。
- 解析 AnyTLS 节点，过滤机场假节点与高倍率游戏节点。
- 在 `PROXY_PORT`（默认 7890）同时提供 SOCKS5 与 HTTP 代理。
- 新目标先按收藏节点逐个解析并真实访问；第一个拿回数据的节点被选中。
- 选中的节点缓存 `ROUTE_TTL_SECONDS`（默认 180 秒），期间该目标全部走它。
- 当前节点访问失败时立即换下一个候选，不中断客户端请求。
- 收藏节点全部不可用时回退到其余订阅节点，保证连接先建立起来。
- 本地控制 API：查看统计、动态设置收藏节点、指定目标做全节点探测。

## 工作方式

### 选路

每个新目标（域名 + 端口）触发一次“收藏节点竞速”：

1. 收藏节点并发探测，上限 `PROBE_CONCURRENCY`（默认 16）。
2. 探测通过节点打开 AnyTLS 流，按目标协议真实访问：
   HTTPS 做完整 TLS 握手并发 HTTP 请求；HTTP 发 HTTP 请求；
   其他端口以隧道成功建立为准。
3. 取延迟最低的成功节点，作为该目标的路由缓存。
4. 缓存过期或当前节点失败，重新竞速。

目标协议判断：客户端首包是 HTTP 方法则为 HTTP；是 TLS ClientHello 则为 HTTPS；
否则按端口推断（443 当 HTTPS）。

收藏节点由 `FAVORITE_PATTERNS`（正则，分号分隔，默认 `^Large`）与
`FAVORITE_NODES`（名称或前缀，逗号分隔）决定。也可通过控制 API 动态修改。

### 节点即微服务

每个节点各自维护 AnyTLS 会话池，按 `SESSION_MAX_STREAMS`、`SESSION_MAX_AGE_SECONDS`
复用与淘汰。节点连接或会话失败会进入 `FAIL_COOLDOWN_SECONDS` 冷却，冷却期间探测跳过它。

节点服务器域名可通过 `NODE_HOSTS` 固定 IP，例如：

```
NODE_HOSTS=api.example.com=203.0.113.7
```

没有固定 IP 时会解析全部 A/AAAA 并逐个尝试。

### 订阅刷新

后台按 `REFRESH_MINUTES`（默认 360）刷新订阅。刷新时保留身份未变的节点及其会话，
新节点加入、消失节点移除，不中断正在使用的连接。`0` 关闭刷新。

每次成功拉取都会写入节点缓存 `DATA_DIR/subscription-nodes.json`（600）。
订阅端点临时不可用时，启动会回退到这份缓存，并立刻在后台重新拉取一次。
刷新失败后最多 60 秒重试一次，直到成功再恢复 `REFRESH_MINUTES` 间隔。

### 连接与文件描述符

单个请求结束后，另一方向最多再转发 5 秒（`HALF_CLOSE_IDLE`）就关闭，
所以客户端断开后不会留下长期占用的 CLOSE-WAIT 连接。

进程同时处理的客户端连接数上限为 `MAX_CONNECTIONS`（默认 1024），超出的连接排队等待，
不会出现 accept 失败。程序启动时会把文件描述符软上限提到硬上限，
服务单元另外设置了 `LimitNOFILE=65536`。

## 控制 API

监听 `127.0.0.1:7893`，仅回环，无认证。`CONTROL_PORT=0` 关闭。

### 查看状态

```
curl -s http://127.0.0.1:7893/v1/stats
```

返回：

- `nodes`：全部节点名、是否收藏、服务器与端口。
- `routes`：当前路由缓存，含目标、节点名、探测延迟与剩余有效期。

### 动态设置收藏节点

```
curl -s http://127.0.0.1:7893/v1/favorites \
  -H 'Content-Type: application/json' \
  -d '{"patterns":["^Large 香港"],"nodes":["Large 日本01"]}'
```

`patterns` 与 `nodes` 都可省略字段以保留当前值；给空数组表示清空。

### 测试目标

```
curl -s http://127.0.0.1:7893/v1/test \
  -H 'Content-Type: application/json' \
  -d '{"targets":["https://www.google.com/generate_204"],"timeout_ms":3000}'
```

默认只测收藏节点；`"all_nodes":true` 测全部节点。单次最多 8 个目标。
返回每个目标的每节点结果与最佳节点。

### 清除路由缓存

```
curl -s http://127.0.0.1:7893/v1/clear -d '{}'
curl -s http://127.0.0.1:7893/v1/clear -d '{"target":"www.google.com:443"}'
```

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SUB_URL` | 无，必填 | 订阅地址 |
| `PROXY_PORT` | `7890` | 混合 HTTP/SOCKS 端口 |
| `CONTROL_PORT` | `7893` | 本地控制 API。`0` 关闭 |
| `ALLOW_LAN` | `false` | 是否允许局域网访问代理端口 |
| `REFRESH_MINUTES` | `360` | 订阅刷新间隔。`0` 关闭 |
| `EXCLUDE_KEYWORDS` | `官网地址,剩余流量,套餐时间,应急,倍率:10,game` | 节点过滤词 |
| `NODE_HOSTS` | 空 | 节点域名固定 IP，如 `api.example.com=203.0.113.7` |
| `FAVORITE_PATTERNS` | `^Large` | 收藏节点正则，分号分隔 |
| `FAVORITE_NODES` | 空 | 收藏节点名称或前缀，逗号分隔 |
| `ROUTE_TTL_SECONDS` | `180` | 路由缓存时间 |
| `PROBE_TIMEOUT_MS` | `3000` | 单节点探测超时 |
| `CONNECT_TIMEOUT_MS` | `5000` | 节点连接 / TLS / 建流超时 |
| `PROBE_CONCURRENCY` | `16` | 最多并发探测数 |
| `MAX_CONNECTIONS` | `1024` | 同时处理的客户端连接上限 |
| `FAIL_COOLDOWN_SECONDS` | `30` | 失败节点冷却时间 |
| `SESSION_MAX_STREAMS` | `32` | 单会话最多流数 |
| `SESSION_MAX_AGE_SECONDS` | `1800` | 会话最长寿命 |
| `DATA_DIR` | `~/.local/share/ssr-proxy` | 数据目录 |

## 构建与测试

```
cargo build --release
cargo test
python3 tests/integration.py target/debug/ssr-proxy
```

集成测试用伪造订阅与伪造 AnyTLS 节点，不访问外部网络，端口使用 17890/17893/18xxx。
测试覆盖收藏匹配、竞速选路、缓存复用与过期、失败切换、回退、动态收藏和控制 API。

## 使用代理

```
curl -x http://127.0.0.1:7890 https://api.ipify.org
curl --socks5-hostname 127.0.0.1:7890 https://api.ipify.org
```

## 文件位置

- 程序：`~/.local/bin/ssr-proxy`
- 环境变量：`~/.config/ssr-proxy.env`
- 服务：`~/.config/systemd/user/ssr-proxy.service`

## 限制与风险

- 只支持 AnyTLS 节点；订阅中的 SSR 节点会被跳过并记录日志。
- 只提供本地代理，不做系统级透明代理配置，不提供图形界面。
- 控制 API 无认证，任何本地进程都能调用。
- 路由缓存保存在内存，重启后重新探测。
- 新目标的首次请求要等收藏节点竞速完成（通常数百毫秒到数秒）。
- 不转发 UDP。

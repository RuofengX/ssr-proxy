# ssr-proxy

把订阅变成本机 HTTP/SOCKS 代理。程序用 mihomo 做代理内核。
Rust 程序负责订阅、健康探测、按域名调度和本地控制 API。

## 功能

- 拉取 SSR 与 AnyTLS 混合订阅。
- 生成权限为 0600 的 mihomo 配置。
- 启动并守护 mihomo。
- 定期刷新订阅。配置变化时重启 mihomo。
- 提供 HTTP 与 SOCKS 混合端口。
- 为每个已发现域名提供粘性节点。
- 并发探测池保持 8 到 16 个探测连接。
- 每次健康检查并发发送冗余探测包。
- 节点故障后立即切换，不逐节点串行试错。
- 欧洲节点全部失效时回退到全部订阅节点。
- 订阅刷新使用热加载，避免重启 mihomo 造成中断。
- 看守 mihomo 控制端口。无响应时自动重启 mihomo。
- 慢速轮巡全部节点和全部高频目标。
- 提供全节点目标测试 API。
- 保留 `EXCHANGE`、欧洲节点与 `GEOIP,CN,DIRECT` 规则。

程序不把订阅地址和节点密码写入日志。配置文件仍含节点密码。
不要公开 `config.yaml`。

## 工作方式

### 域名粘性

程序通过 mihomo `/connections` API 采样本地连接。
它记录目标域名或目标 IP 的出现频率。

每个新域名获得一个独立 `select` 组。组名由域名哈希生成。
程序热加载配置并加入精确 `DOMAIN` 规则。

域名组使用现有默认节点集合。欧洲节点存在时，只使用欧洲节点。
没有欧洲节点时，使用全部节点。交易所域名继续使用 `EXCHANGE` 组。

程序不按延迟主动换节点。只有当前节点探测失败时才切换。
切换前会测试候选节点到该域名的连通性。
已通过的域名目标结果优先。成功率相同时，延迟较低者优先。

新域名先经过 `PROXY`。程序发现后批量热加载规则。
热加载由 `DOMAIN_ROTATE_INTERVAL_SECONDS` 控制。
热加载失败时，程序重启 mihomo。

### 健康探测与快速切换

程序使用固定大小的探测线程池。默认 12 个 worker。
每个 worker 同时持有一个连接。
它调用 mihomo 单节点 delay API。
池大小由 `PROBE_WORKERS` 控制。可用范围为 1 到 32。

每次节点健康检查发送 `PROBE_REDUNDANCY` 个并发探测包。默认 3 个。
只要其中一个探测包成功，节点就判定为可用。
延迟取所有成功探测包的最小值。
所有探测包都失败时，程序累计一次失败轮次。
连续失败达到 `FAIL_THRESHOLD` 时，节点判定为 down。默认阈值为 2。

当前使用的节点每 `FAST_PROBE_INTERVAL_MS` 毫秒检查一次。默认 2000 毫秒。
候选节点同样保持热探测。
这样故障发现时间接近单次探测超时。
单次快速探测超时由 `FAST_PROBE_TIMEOUT_MS` 控制。
未设置时，程序取 `PROBE_TIMEOUT_MS` 与 3000 毫秒中的较小值。

节点判定为 down 后，程序立即切换受影响的分组。
分组包括 `PROXY`、`EXCHANGE` 和全部粘性域名组。
候选节点按缓存的目标延迟与节点延迟排序。
程序不做串行候选探测。
没有健康欧洲节点时，程序使用 `ALL_NODES` 组回退到任意健康订阅节点。

down 状态的节点按更慢的间隔探测。恢复后自动回到可用集合。
节点状态记录连续失败次数、最后成功时间和延迟。

### 慢速探测

程序保留三类慢速探测：

1. 活跃域名探测。定期检查粘性组当前节点到域名目标的结果。
2. 节点轮巡。逐个检查全部订阅节点到 `PROBE_URLS` 的结果。
3. 目标轮巡。逐个检查全部节点到高频目标的结果。

这些探测同样进入并发探测池。慢速探测不会阻塞主循环。
所有探测都调用 mihomo 单节点 delay API。
成功结果记录延迟。失败结果记录不可用状态。

### 服务自愈

主循环不执行阻塞的网络操作。
订阅刷新在独立线程执行。
全节点测试在独立线程执行。

订阅内容变化时，程序写入新配置并调用 mihomo 热加载接口。
热加载失败时，程序才重启 mihomo。

程序每 `WATCHDOG_INTERVAL_SECONDS` 秒检查 mihomo 控制端口。默认 5 秒。
连续两次检查失败时，程序重启 mihomo 并恢复分组选择。

`GET /v1/stats` 可查看连接频率、粘性选择和健康状态。

### 全节点目标测试

控制端口默认是 `127.0.0.1:7893`。
它只监听回环地址。`ALLOW_LAN=true` 也不会开放控制端口。

测试全部订阅节点。每个节点逐个访问全部目标。
响应按成功率选择最佳节点。成功率相同时选择平均延迟最低者。
响应包含每个节点到每个目标的结果。

全节点测试会更新目标健康缓存。它不改变现有粘性选择。
测试在独立线程并行执行，不阻塞主循环和健康探测。
目标多或节点慢时，测试会耗时较长。

## 文件位置

- 程序：`~/.local/bin/ssr-proxy`
- 内核：`~/.local/share/ssr-proxy/bin/mihomo`
- 运行目录：`~/.local/share/ssr-proxy/run`
- 配置：`~/.local/share/ssr-proxy/run/config.yaml`
- 环境变量：`~/.config/ssr-proxy.env`
- 服务：`~/.config/systemd/user/ssr-proxy.service`

## 使用代理

代理地址：

```
http://127.0.0.1:7890
socks5://127.0.0.1:7890
```

测试：

```
curl -x http://127.0.0.1:7890 https://api.ipify.org
curl -x http://127.0.0.1:7890 -I https://www.google.com
curl -x http://127.0.0.1:7890 -I https://www.baidu.com
```

给单个命令设置代理：

```
export http_proxy=http://127.0.0.1:7890
export https_proxy=http://127.0.0.1:7890
```

## 控制 API

### 测试显式目标

目标可以是 URL 或域名。域名自动补成 HTTPS 根路径。
IP 地址自动补成 HTTP 根路径。单次最多 16 个目标。

```
curl -s http://127.0.0.1:7893/v1/test \
  -H 'Content-Type: application/json' \
  -d '{"targets":["https://www.google.com/generate_204","example.com"]}'
```

使用可选目标集合：

```
curl -s http://127.0.0.1:7893/v1/test \
  -H 'Content-Type: application/json' \
  -d '{
    "targets":["alpha.example"],
    "target_set":{"name":"work","targets":["beta.example/status"]}
  }'
```

`target_set.name` 是返回结果中的集合名。
`target_set.targets` 会与顶层 `targets` 合并。
`target_set` 也可以只是字符串。字符串只设置集合名。

响应中的最佳节点示例：

```
{
  "node": "003 荷兰 Large C",
  "success": 2,
  "total": 2,
  "success_rate": 1.0,
  "average_delay_ms": 70,
  "results": [
    {"target":"https://alpha.example/","ok":true,"delay_ms":100},
    {"target":"https://beta.example/status","ok":true,"delay_ms":40}
  ]
}
```

顶层响应还包含 `target_set`、`source`、规范化后的 `targets` 和 `nodes`。
`nodes` 含全部节点的同类明细。没有可用节点时，`best` 为 `null`。

### 测试高频目标

发送空对象可复用连接统计：

```
curl -s http://127.0.0.1:7893/v1/test \
  -H 'Content-Type: application/json' -d '{}'
```

程序使用达到 `DOMAIN_STATS_MIN_CONNECTIONS` 的目标。
没有高频目标时返回 HTTP 400。

### 查看调度状态

```
curl -s http://127.0.0.1:7893/v1/stats
```

返回字段：

- `connections`：目标与采样次数。
- `domains`：域名、当前节点和粘性组。
- `node_health`：节点通用探测结果，含连续失败次数。
- `target_health`：节点到目标的探测结果。
- `proxy_node`：`PROXY` 组当前节点。
- `exchange_node`：`EXCHANGE` 组当前节点。
- `all_nodes_node`：`ALL_NODES` 组当前节点。
- `pool`：探测池的 worker 数、在飞任务数、冗余数与快速探测参数。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SUB_URL` | 无，必填 | 订阅地址 |
| `PROXY_PORT` | `7890` | HTTP/SOCKS 混合端口 |
| `CONTROL_PORT` | `7893` | 本地控制 API。`0` 关闭 |
| `CONTROLLER_PORT` | `9090` | mihomo 外部控制端口，仅回环 |
| `REDIR_PORT` | `7892` | mihomo redir 端口 |
| `DNS_PORT` | `1053` | mihomo DNS 端口 |
| `ALLOW_LAN` | `false` | 是否允许局域网访问代理端口 |
| `REFRESH_MINUTES` | `360` | 订阅刷新间隔。`0` 关闭 |
| `PROBE_URLS` | Google 的两个 `generate_204` URL | 通用探活地址，逗号分隔 |
| `PROBE_INTERVAL_SECONDS` | `60` | 活跃域名探测间隔。`0` 关闭 |
| `PROBE_TIMEOUT_MS` | `5000` | 单次慢速节点探测超时 |
| `FAST_PROBE_INTERVAL_MS` | `2000` | 活跃节点和热候选节点探测间隔 |
| `FAST_PROBE_TIMEOUT_MS` | 取 `PROBE_TIMEOUT_MS` 与 3000 的较小值 | 单次快速探测超时 |
| `PROBE_WORKERS` | `12` | 并发探测线程数，范围 1 到 32 |
| `PROBE_REDUNDANCY` | `3` | 每次健康检查的并发冗余探测包数量 |
| `FAIL_THRESHOLD` | `2` | 连续失败轮次达到此值后判定节点 down |
| `WATCHDOG_INTERVAL_SECONDS` | `5` | mihomo 控制端口看守间隔。`0` 关闭 |
| `NODE_CHECK_INTERVAL_SECONDS` | `15` | 单个节点轮巡间隔。`0` 关闭 |
| `TARGET_CHECK_INTERVAL_SECONDS` | `20` | 单个目标节点对轮巡间隔。`0` 关闭 |
| `CONNECTION_POLL_INTERVAL_SECONDS` | `5` | 连接采样间隔。`0` 关闭动态发现 |
| `DOMAIN_ROTATE_INTERVAL_SECONDS` | `60` | 新域名规则热加载间隔。`0` 立即加载 |
| `DOMAIN_STATS_MIN_CONNECTIONS` | `5` | 高频目标所需采样次数 |
| `EXCLUDE_KEYWORDS` | `官网地址,剩余流量,套餐时间,应急,倍率:10,game` | 节点过滤词 |
| `NODE_HOSTS` | 空 | 节点服务器域名的固定 IP 映射，逗号分隔，如 `api.example.com=203.0.113.7` |
| `MIHOMO_BIN` | 数据目录下的 `bin/mihomo` | mihomo 路径 |
| `DATA_DIR` | `~/.local/share/ssr-proxy` | 数据目录 |

`NODE_HOSTS` 写入 mihomo 配置的 `hosts`，并启用 `dns.use-hosts`。
当节点域名解析出多个 IP，且其中一个 IP 能建立 TCP 连接但不转发数据时，用它固定可用 IP。

默认 `PROBE_URLS`：

```
https://www.gstatic.com/generate_204,https://www.google.com/generate_204
```

每个轮巡间隔控制一项检查，不代表全量扫描周期。
全量扫描周期约等于间隔乘以节点数或目标节点对数量。

机场常把官网地址、剩余流量和套餐时间做成假节点。
默认过滤这些名称与高倍率游戏节点。保留全部节点：

```
EXCLUDE_KEYWORDS=
```

## 安装与更新

```
cd ~/Coding/ssr-proxy
./install.sh
```

首次安装会生成 `~/.config/ssr-proxy.env`。
填入 `SUB_URL` 后再次运行 `install.sh`。

手工更新：

```
cd ~/Coding/ssr-proxy
cargo build --release
install -Dm755 target/release/ssr-proxy ~/.local/bin/ssr-proxy
systemctl --user restart ssr-proxy.service
```

## 构建与测试

宿主机没有 C 编译器。在 toolbox nix 容器里构建：

```
toolbox run -c nix -- bash -lc \
  'cd ~/Coding/ssr-proxy && nix shell nixpkgs#gcc --command cargo +1.96.0 build --release'
```

运行单元测试：

```
toolbox run -c nix -- bash -lc \
  'cd ~/Coding/ssr-proxy && nix shell nixpkgs#gcc --command cargo +1.96.0 test'
```

先构建 debug 程序，再运行隔离集成测试：

```
toolbox run -c nix -- bash -lc \
  'cd ~/Coding/ssr-proxy && nix shell nixpkgs#gcc --command cargo +1.96.0 build'
toolbox run -c nix -- bash -lc \
  'cd ~/Coding/ssr-proxy && nix shell nixpkgs#gcc --command python3 tests/integration.py target/debug/ssr-proxy'
```

集成测试使用临时目录与 17890、17893、19090 等测试端口。
测试使用伪造 mihomo 服务，不访问线上服务。
测试验证失败切换、域名粘性、不同域名分流和控制 API。
测试结束会清理临时进程与目录。

nix 产物的 PT_INTERP 指向 `/nix/store`。它不能直接在宿主机运行。
安装时需按宿主环境处理 PT_INTERP。不要让安装脚本覆盖未知二进制。

## 服务管理

```
systemctl --user status ssr-proxy.service
systemctl --user restart ssr-proxy.service
systemctl --user stop ssr-proxy.service
journalctl --user -u ssr-proxy.service -n 50 --no-pager
```

## 故障排查

检查代理与控制端口：

```
ss -lntp | grep -E '7890|7893|9090'
curl -s http://127.0.0.1:7893/v1/stats
```

节点全部不可用时：

- 检查订阅是否到期。
- 检查 `PROBE_URLS` 是否可访问。
- 查看控制 API 的逐节点结果。
- 检查机场是否临时故障。

## 限制与风险

- 只提供本地代理，不做系统级透明代理配置。
- 不提供图形界面。
- 控制 API 没有认证。任何本地进程都能调用它。
- mihomo 控制 API 也没有认证。它只监听回环地址。
- 全节点测试是顺序操作。最坏耗时随节点数与目标数增长。
- 新域名热加载可能重建部分 mihomo 内部状态。
- 连接统计保存在内存。重启后清零。
- mihomo 采用 GPL-3.0 许可证，作为独立进程调用。
- 本项目的 Rust 代码采用 MIT 许可证。

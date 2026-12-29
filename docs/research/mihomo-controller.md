# mihomo 控制 API 调研

访问日期：2026-12-21。

## 参考

- 配置文档：https://wiki.metacubex.one/en/config/general/
- 路由源码：https://github.com/MetaCubeX/mihomo/tree/Meta/hub/route
- 项目与许可证：https://github.com/MetaCubeX/mihomo
- 本机版本：Mihomo Meta v1.19.33 linux amd64。
- 许可证：GPL-3.0。本项目只启动独立进程，不链接其代码。

## 三种复用关系

- 直接嵌入：不采用。项目不引入 Go 内核或库依赖。
- 调用：采用。使用现有独立 mihomo 进程和回环 REST API。
- 学习：采用。按配置文档和路由源码确认接口边界。

## 采用接口

- `GET /connections`：读取活动连接目标。
- `GET /proxies/{name}/delay`：测试单节点到指定 URL 的延迟。
- `PUT /proxies/{group}`：设置 `select` 组的当前节点。
- `PUT /configs?force=true`：从现有配置路径热加载。

外部控制地址固定为 `127.0.0.1`。默认不设置 API secret。
绑定回环地址是本方案的访问边界。

## 验证

临时实例已验证动态 `select` 配置、组选择和配置热加载。
真实配置测试使用虚拟 SSR 节点，不使用线上订阅。
测试没有连接或修改线上 7890、9090 端口。

## 取舍

Rust 标准库足够完成回环 HTTP 调用和响应解析。
因此保持零 crate 依赖。节点探测复用 mihomo 自身协议实现。
这样不需要在 Rust 中重新实现 SSR 或 AnyTLS。

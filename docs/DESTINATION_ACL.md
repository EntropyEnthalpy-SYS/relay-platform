# 目的地访问控制

0.34.0 为规则增加目的地允许/拒绝列表，补充分流与访问控制的网络层基础。

## 面板给租户规则添加的限制（1b）

每台服务器**下一次发布**时生效，升级本身不重新发布。面板按每条规则的所有者判断。非系统管理员的规则即使由系统管理员代发，也会得到下文保留集合对应的 23 条网段和配置里各条规则、协议网关的具体监听 IP（不含通配地址）。标准 NAT64 前缀只拦其中的保留地址；本地用途 `64:ff9b:1::/48` 整段拒绝。其他私网仍按原有开关处理。控制器不知道节点的全部网卡地址，请用服务器出站规则集补齐。独立命令行转发没有面板角色，不会自动添加这份名单。

新写入的保留目标 IP 会使发布失败。已有目标不阻止无关发布，但名单下发后实际连接会被拒绝；域名也按解析后的地址检查。模板、链路各跳、共同规则和跨面板共享都在发布时合并名单。健康探测也遵守名单。反向隧道公网端从不直连目标，见[私网端的两层限制](REVERSE_TUNNELS.md)。使用上游代理的受限规则改由本机解析目标；只有上游能解析的名字请改用 IP。新增或改动的规则也不能直接指定保留 IP 作为 DNS 或上游代理。系统解析器不受影响。新 Agent 对代理域名的解析结果检查 23 条保留网段，不把目标端口限制套在代理上。旧 Agent 只有发布检查。

拒绝名单变化会断开会话。新增监听 IP 可能影响所有受限规则；删除监听 IP 时通常保留旧条目，等修改该规则再清理，哪怕只改名也可能断开。名单已满时会先清理过时条目。合计超过 256 条时，新建或修改会被拒绝；未修改的旧规则会停用并断开会话，不妨碍其他规则发布。请删减自己的条目后手动启用并发布。面板添加的条目只读。

确需本机目标时，由系统管理员建立自己所有的规则。租户指定管理员为所有者不能取得豁免，修改管理员规则也会收紧。无关发布不影响既有豁免。控制器每次重算共享额度归属，因此普通变更比较忽略 `budget_ids`。启停算变更，自动发布修改了规则内容也要检查。

**与 v10 的差别**：原方案不允许任何内部任务保留改动规则的豁免，这会使链路恢复时原本允许的本机转发断开。现在只有链路恢复内部代码能标记恢复，并在同一写入事务中与当前配置逐字段比较：仅限系统管理员所有、原先不受限、只改启停和目标暂停状态（含暂停截止时间）。预算、名单、目的地等任何其他字段不同都不适用。接口、租户和其他内部任务不能设置该标记。

## 规则字段

```json
{
  "allow_destinations": ["*.example.com", "10.0.0.0/8", "203.0.113.7"],
  "deny_destinations": ["secret.example.com", "10.9.0.0/16"],
  "allow_destination_ports": ["443", "8000-8080"],
  "deny_destination_ports": ["8443"]
}
```

- 支持：`*`、IPv4/IPv6 地址、CIDR、精确域名、`*.example.com`/`.example.com` 后缀。
- 后缀只匹配子域名：`*.example.com` 匹配 `api.example.com`，不匹配 `example.com` 本身，也不匹配 `badexample.com`（0.149.0 及更早版本会误匹配后者，本版本修正；需要裸域名时另写一条精确域名）。命名的防火墙规则集使用同一套匹配，见 [FIREWALL.md](FIREWALL.md)。
- 不接受端口、URL、协议前缀或路径；非法模式在配置校验阶段明确拒绝。域名大小写不敏感，末尾点被忽略。
- 域名条目只比较客户端请求的名称本身；解析器使用搜索域时，`db` 这样的短名称可能被补全为另一个完整名称（例如 `db.internal.corp`）后解析，从而绕过域名条目。要可靠地拒绝内部服务，请用 IP/CIDR 条目拒绝内部地址段。
- 拒绝优先；允许列表为空表示“除拒绝外全部允许”，非空则是白名单。
- 匹配同时检查原始域名（代理目的地/域名目标）和解析后的每个 IP。域名/后缀允许授权该主机未拒绝的解析地址；IP/CIDR 允许只授权匹配的地址。解析结果会在拨号前排掉不允许的地址，不会因“任一地址匹配”而放行其他地址。
- 目的地端口策略：`allow_destination_ports` / `deny_destination_ports`，支持单端口 `443`、范围 `8000-8080`、`*`；拒绝优先，空允许为全通。端口与主机/IP 策略同时满足才放行；BIND 对端端口也受同一策略约束。
- 适用于固定 TCP/UDP 目标、Shadowsocks、SOCKS5 TCP/BIND、HTTP CONNECT、多路径路径和 SOCKS5 UDP 目标；预热连接也不会绕过。BIND 的入站对端还会检查来源 ACL、目的地 ACL 和私网策略。
- 端口策略在解析后逐地址执行；混合 A/AAAA 中端口不匹配的地址被过滤。
- 记录仍在规则 JSON 中，schema v5 和恢复日志格式 4 不变。

## 客户端自选目的地的保留集合（Q6，0.155.0）

SOCKS5（CONNECT、UDP ASSOCIATE）、HTTP CONNECT、HTTP/2 CONNECT（受管和命令行 `relay http2-connect`）、Shadowsocks（TCP、UDP）、协议网关的本地桥和反向复用命令行的 `--udp-socks5` 由**客户端**选目的地。对这些目的地，下面的地址**永远被拒绝**，`allow_private_destinations` 为真也一样，域名在解析后逐个地址检查：

- 回环（127.0.0.0/8、`::1`）、未指定地址（`0.0.0.0/8`、`::`）、链路本地（169.254.0.0/16，含 169.254.169.254；`fe80::/10`）、组播、广播；
- 四个云元数据地址：100.100.100.200、168.63.129.16、`fd00:ec2::254`、`fd20:ce::254`；
- 带着 IPv4 地址的 IPv6 形式：IPv4 映射（`::ffff:a.b.c.d`，按其中的 IPv4 判定）、IPv4 兼容（`::/96`）、6to4（`2002::/16`）、Teredo（`2001:0::/32`）、本地用途 NAT64 `64:ff9b:1::/48` 中按 /48、/56、/64、/96 任一长度解出的上述地址；知名前缀 NAT64 `64:ff9b::/96` 按其中的 IPv4 判定。

其余私有地址（10/8、172.16/12、192.168/16、100.64/10、198.18/15、ULA、`2001:db8::/32`）仍由 `allow_private_destinations` 决定，目的地名单、服务器出站规则集照常生效。目的地检查拒绝时记录 `destination_denied`。出站规则集先拒绝时仍记为 `firewall`。未指定地址（`0.0.0.0`、`::`）和组播可能在解析阶段因没有可用的单播地址而失败，此时没有目的地拦截记录；BIND 回连对端被拒只写调试日志。

副作用（同一判定也用于两处来源检查）：

- **SOCKS5 BIND 的回连对端**：落在上面集合里的对端被拒，**包括回环对端**——0.150.0 在 `allow_private_destinations` 为真时接受来自 127.0.0.1 的回连（`tests/firewall.rs` 的 `a_socks5_bind_peer_must_pass_the_inbound_sets` 证明了这一点），本版起拒绝；链路本地、NAT64 等形式同样被拒。
- **Shadowsocks UDP 回包的来源**：来自这些地址的回包被丢弃。目的地本身已不可能是这些地址，所以这是一致的收紧。

不受影响：规则的固定目标（`targets`）、健康检查、规则的 `dns_cache` 和系统解析器、上游代理（`egress_proxy`）都不经过这一判定；它们由目的地名单和服务器出站规则集管理，见 [FIREWALL.md](FIREWALL.md)。

**经上游代理时的域名**：任何规则配了 `egress_proxy`、开启 `allow_private_destinations`、目的地允许名单为空或允许该域名、禁止名单没有 IP 或网段条目，且服务器出站规则集不需要按地址判定时，合规域名原样交给上游解析。本节点看不到结果，无法检查上面的保留地址。如果上游就在本机，`localhost` 等名字可能到达本机回环。要强制本地解析，请关闭 `allow_private_destinations`，或在目的地禁止名单里加 IP 或网段条目。只在允许名单里加 IP 不能保证已获准的域名在本地解析。字面 IP 照常检查，不发 DNS 查询。

**测试覆盖**：`q6_hidden_loopback_is_refused_even_with_the_test_gate` 和 `q6_refuses_loopback_before_the_upstream_is_asked` 在生产和测试两种设置下检查客户端原始地址。测试设置允许字面回环，但拒绝映射和 NAT64 形式的回环；只检查解析后的地址无法区分映射和字面回环。

协议网关的 Reality 伪装回落经本地桥发出，也受这一判定：`handshake` 写成上面集合里的**字面 IP** 时配置校验直接拒绝；写成域名时在运行时解析后判定，落在集合里则回落失败。要回落到本机网站，请让它监听在私有地址或本机公网地址上。

**测试**：`shadowsocks.rs` 的单元测试逐个地址检查上面的集合、私有地址只看开关、公网地址放行（含 `64:ff9b::808:808`、`2001:4860:4860::8888`、`2003::1`）；`tests/connections.rs` 的 `q6_refuses_loopback_on_every_inbound_whose_client_chooses_it` 用生产闸门、开关为真，逐个覆盖 SOCKS5 CONNECT 与 UDP、HTTP CONNECT（地址和解析到回环的域名）、HTTP/2 CONNECT、Shadowsocks TCP 与 UDP，回显服务收不到任何东西，每次拒绝在对应规则下计一次 `destination_denied`；`the_production_agent_refuses_client_chosen_loopback` 经真实 `agent::run` 拒绝 127.0.0.1 与 `::ffff:127.0.0.1`；`tests/egress_proxy.rs` 的 `q6_refuses_loopback_before_the_upstream_is_asked` 覆盖经上游代理的那条路，回环上的上游本身照常可用；命令行的 `relay http2-connect` 与 `--udp-socks5` 各有一条；`tests/managed_gateways.rs` 里，Reality 的字面保留地址在保存时被拒、私有地址和域名照常接受，另有一条需要 sing-box 的 `q6_gateway_clients_cannot_reach_loopback`（VLESS 走 TCP、Hysteria2 走 UDP）。

**测试中的回环放行**：集成测试在同一进程里把真实流量送到回环上的回显服务。为此 `relay_platform::shadowsocks::DestGate` 有一个只供测试的值 `DestGate::allow_loopback_for_tests()`：它只把**字面**回环地址（127.0.0.0/8、`::1`）当作私有地址放行（仍受开关、名单和规则集管），其余类别和映射、嵌入形式的回环照样拒绝。它只能作为参数传给 `Engine::with_dest_gate`、`agent::run_with_dest_gate`、`http2_connect::serve_with_gate`、`serve_tls_with_gate`、`reverse_mux::client_mux_udp_socks5_with_allowlist_gated` 和各服务器的 `with_gate`；没有从字符串、配置、API、环境变量或命令行得到它的入口，也不实现 `Deserialize`。生产路径一律使用缺省值（严格集合），发布构建与调试构建行为相同。两条守卫测试保证这一点：`engine::tests::dest_gate_guard::gate_production_paths_are_strict` 检查已知的生产构造路径；`shadowsocks::tests::gate_is_never_relaxed_in_production` 扫描 `src/`，生产代码里一次都不许出现这个构造函数或对应的私有变体。

## 界面与 API

规则编辑器“高级”区域增加两个多行输入；API 直接使用上述字段。普通规则 JSON 省略空列表，保持旧配置兼容。面板的“功能进度”列出目的地 ACL。

## 验证与限制

- 单元测试覆盖后缀/精确域名、CIDR/IP、拒绝优先、空允许列表和非法模式。
- Engine 测试覆盖拒绝时目标 listener 完全不会收到连接，以及允许 CIDR 时真实 TCP 回显；模式在固定目标路径统一执行。
- 未实现端口范围、GeoIP/ASN、协议组合、域名正则、规则优先级/多规则链、DNS 解析前后语义分离、每用户策略、真实 Cloudflare/域名污染测试和浏览器点击验收；模块 18 仍为部分实现。

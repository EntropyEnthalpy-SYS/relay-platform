# 客户端订阅

0.21.0 增加用户级客户端订阅：控制器把该用户在启用节点上的 Shadowsocks 入站规则渲染成常见客户端格式，并通过一个独立、可撤销的链接公开。它不把控制器会话、节点凭据或 API 令牌交给客户端；链接只包含节点地址、端口和 Shadowsocks 密钥。

订阅也可以只下发使用者自己的 Shadowsocks 和 SOCKS5 节点（面板新建订阅的默认做法，订阅里看不出面板，见「[不暴露面板](#不暴露面板)」）：节点先加入「[节点池](#节点池)」，各订阅再勾选要下发的节点，并可以让一个节点经另一个节点连接，例如 SOCKS5 出口经前置的 SS 节点（代理链），见「[你自己的节点与代理链](#你自己的节点与代理链)」。Clash、sing-box 和 Surge 格式按订阅选择的「[分流模板](#分流模板)」带分流规则，Clash Verge 和 Shadowrocket（小火箭）都能导入 Clash 格式；链接可以使用专门的订阅域名，见「[订阅域名](#订阅域名)」和「[导入客户端](#导入客户端)」。

## 数据与安全边界

订阅记录保存在 `metadata` 的 `subscription:<id>`，公开令牌索引保存在 `subscription_token:<sha256>`，节点池中的节点保存在 `subscription_pool:<id>`，分流模板保存在 `subscription_routing:<id>`，每个用户的默认模板保存在 `subscription_routing_default:<用户 id>`，订阅和节点池节点的管理分类保存在 `subscription_category:subscription:<id>` 和 `subscription_category:pool:<id>`。因此 schema v5、恢复日志格式和备份流程不变；记录随控制器数据库、备份和连续恢复日志一起保存。令牌使用 `rsub_` 加 32 字节随机十六进制，只保存 SHA-256 哈希，创建或轮换时返回一次明文。

- 每个用户最多 1000 个订阅，一个账号可以为它服务的每个人各建一条；名称 1..120 字节。
- 可选备注 `note`：一行，最多 200 个字符，只在面板和管理 API 中显示，不进入生成内容；空白等于没有备注。
- 可选管理分类 `categories`：订阅和节点池节点各最多 8 个，每个最多 32 个字符，不能含 `,`、`，`、`、` 或控制字符；首尾空白去掉，空白和重复的忽略。分类与备注一样只在面板和管理 API 中显示，不进入生成内容，与分流模板里的网站分类无关，见「[分类、搜索与批量归类](#分类搜索与批量归类)」。
- 到期时间 1..3650 天。过期、删除、轮换后的旧令牌（宽限期外）、所属用户被停用或删除、请求来源不在 `allow_sources` 内时，公开端点返回 401，不返回节点信息。
- 公开端点按令牌限频：60 次/分钟，进程内计数，重启清零。它不替代反向代理或出口限频。
- 任何持有链接的人都可以读取连接参数，因此应把链接当作密码；泄露后立即在面板轮换或删除。令牌出现在 URL 路径中，反向代理访问日志可能记录它；生产部署应关闭或脱敏该路径的查询/路径日志。
- 公开端点只返回内容，不需要登录；管理 API 需要登录会话或带范围的 API 令牌。读取列表和预览需要 `read`，创建/编辑/轮换/删除需要 `users:write`，并仍受账号角色与租户边界限制。只读用户不能创建、编辑、轮换或删除。
- 系统管理员可管理所有订阅；租户管理员可管理本租户普通用户的订阅；普通用户只能管理自己的订阅。租户管理员不能管理系统管理员的订阅。

## 支持的格式

包含**启用中的 Shadowsocks 入站**规则（`inbound_shadowsocks` 非空）和**受管协议入口**规则（`protocol_gateway` 非空，见下方「受管协议入口」）。普通 TCP/TLS/WS/WSS 规则不是客户端代理协议，会在预览的 `skipped` 列表中写明原因，而不是静默消失；某个格式无法表达的协议入口同样列入 `skipped` 并写明原因。

| 格式 | 输出 | 说明 |
| --- | --- | --- |
| `v2ray` | 标准 Base64，解码后每行一个 `ss://` URI 或协议入口的分享链接 | 以 v2rayN 为准；其他读取分享链接列表的客户端支持的协议可能更少 |
| `clash` | Clash / mihomo YAML：`mode: rule`、`proxies`、`proxy-groups`、`rules` | 使用 `type: ss`、`cipher`、`password`、`udp`；主组名为 `节点选择`。Clash Verge（mihomo 内核）和 Shadowrocket 都导入这个格式，代理链用 `dialer-proxy`；规则见「[分流模板](#分流模板)」。Clash Verge 等 mihomo 客户端还会收到 `dns`，见「[DNS](#dns)」。面板新建订阅默认使用此格式 |
| `surge` | 完整的 Surge 托管配置：`[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]`，见下方「Surge 完整配置」 | 逗号或换行密码、IPv6 地址会单独处理；Surge 手册列出 2022 方式中的 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm` |
| `shadowrocket` | 每行一个 `ss://` URI 或协议入口的分享链接 | 可直接导入 Shadowrocket，但分享链接无法表达代理链和 SOCKS5 节点，也不带分流规则；需要这些时在 Shadowrocket 中使用 `clash` 格式 |

2022 方式 URI 使用 `method:password` 的 URL 编码；旧版 AEAD 使用 `base64url(method:password)`，与面板现有分享链接一致。URI 片段使用节点名和规则名生成显示名。

### 受管协议入口

协议入口（VLESS/Reality、VMess、Trojan、TUIC、Hysteria2、AnyTLS，见 [PROTOCOL_GATEWAYS.md](PROTOCOL_GATEWAYS.md)）按各客户端官方文档能导入的写法输出；客户端不支持的组合列入 `skipped`，不会生成客户端用不了的条目。连接地址的选取与 Shadowsocks 相同：模板 `host` 优先，否则使用入口的具体监听 IP；通配监听且没有 `host` 的入口跳过。

| 协议 | `sing_box`、`clash` | `surge` | `v2ray`、`shadowrocket` |
| --- | --- | --- | --- |
| VLESS（TLS 或 Reality，可选 Vision） | 输出 | 跳过：Surge 不支持 VLESS | `vless://` |
| VMess | 输出 | `vmess`，带 `vmess-aead=true`、`tls=true` | `vmess://`（v2rayN JSON） |
| Trojan | 输出 | `trojan` | `trojan://` |
| TUIC v5 | 输出 | `tuic-v5`，`uuid` 与 `password` | `tuic://` |
| Hysteria2 | 输出 | `hysteria2`，混淆写为 `salamander-password` | `hysteria2://` |
| AnyTLS | 输出 | `anytls` | 跳过：Relay 没有 AnyTLS 分享链接 |

- `sing_box` 和 `clash` 的输出不变。
- **Surge**：各行按 [Surge 手册](https://manual.nssurge.com/policy/proxy.html) 书写。证书校验保持开启，不写 `skip-cert-verify`。证书的服务器名与连接地址不同时写 `sni=`，相同时省略（Surge 默认用连接地址作 SNI）。版本要求：Hysteria2 需 iOS 5.8.0 / Mac 5.4.0 及以上，TUIC v5 需 iOS 5.5.1 / Mac 5.1.1 及以上，AnyTLS 与 Hysteria2 Salamander 混淆需 iOS 5.17.0 / Mac 6.4.3 及以上；更旧的 Surge 无法使用这些条目。
- Surge 对这些协议总是转发 UDP，没有逐条关闭的开关（见手册 [UDP Relay](https://manual.nssurge.com/policies/udp.html)），因此这些行不写 `udp-relay`，模板关闭 UDP 或规则只允许 TCP（AnyTLS 总是如此）都无法在 Surge 中表达。规则只允许 TCP 时，节点的协议引擎拒绝 UDP：经这些条目的 UDP 会失败，不会绕过规则。
- Surge 的配置行无法容纳密码（含 Hysteria2 混淆密码）中的逗号、双引号或首尾空格，这类入口在 Surge 格式中跳过。
- TUIC 的拥塞控制和 0-RTT 在 Surge 中没有对应参数：客户端使用自己的默认值，仍可连接。
- **V2Ray 与 Shadowrocket**：每个入口一行，内容与面板「分享链接」相同（格式见 [PROTOCOL_GATEWAYS.md](PROTOCOL_GATEWAYS.md#share-links-and-qr-codes)），显示名为订阅条目名。分享链接同样无法表达证书需要信任私有 CA、规则只允许 TCP 或 TUIC 使用 0-RTT。
- v2rayN 能导入以上每种分享链接（[源码](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Global.cs)）：VLESS、VMess、Trojan、Hysteria2 由 Xray 或 sing-box 内核运行，TUIC 固定使用 sing-box 内核。v2rayN 7.14.0 起也能读取 `anytls://`，但 Relay 的分享链接尚未提供 AnyTLS，因此这两个格式跳过 AnyTLS。
- Shadowrocket 没有公开的官方手册。与官方群组同步的[使用手册](https://lowertop.github.io/Shadowrocket/)列出的协议类型包括 VLESS、VMess、Trojan、Hysteria2、TUIC 和 AnyTLS；这些分享链接尚未在真实 Shadowrocket 中导入验证。

### Surge 完整配置

Surge 订阅是一份可以直接安装、使用的完整配置，Surge 的三种出站模式（规则判定、全局代理、直接连接）都能直接切换：

- 公开链接返回的第一行是 `#!MANAGED-CONFIG <订阅链接> interval=86400 strict=false`，Surge 据此把它当作托管配置，每天自动更新；更新失败时继续使用旧配置。链接使用客户端访问时的地址：反向代理转发的 `Host`，加上 `X-Forwarded-Proto: https` 时的 `https`（否则为 `http`）。面板部署在子路径下时这一行不正确。`Host` 含有无法写入这一行的字符时不写这一行，配置仍可使用但不会自动更新。登录后的预览不含这一行，因为预览不知道订阅令牌。
- `[General]`：`loglevel = notify`、`dns-server = system`、`encrypted-dns-server`（国内加密 DNS，见「[DNS](#dns)」），`skip-proxy` 让本机、局域网和 `*.local` 绕过系统代理，`exclude-simple-hostnames = true`；连通性测试使用 `http://www.apple.com/library/test/success.html`（直连）和 `http://www.gstatic.com/generate_204`（代理）。
- `[Proxy Group]`：
  - `节点选择`：主选择组。先列出经其他节点连接的节点（代理链），再列出 `自动选择`、`Fallback` 和客户端直接连接的条目（直连的你的节点和中转条目）；默认使用第一项，没有代理链时默认 `自动选择`。
  - `自动选择`（`url-test`）：自动使用客户端直接连接的条目中延迟最低的一个。`Fallback`（`fallback`）：按顺序使用其中第一个可用的。客户端直接连接的条目少于两个时，这两个组都不生成（见「[分类与去向](#分类与去向)」）。
  - `中转节点`：只在有节点经中转条目连接时出现，见「你自己的节点与代理链」。
  - 分流模板中每个勾选的分类（私有网络除外）一个选择组，例如 `AI`、`YouTube`、`国内服务`，见「[分流模板](#分流模板)」。
- `[Rule]`（规则判定模式下生效，按顺序匹配）：先是 `RULE-SET,SYSTEM,DIRECT`（Apple 系统服务直连），然后是分流模板的规则，与 Clash 格式逐条相同（IPv6 网段写作 `IP-CIDR6`），最后 `FINAL,节点选择,dns-failed`。局域网由模板的「私有网络」分类直连（`IP-CIDR` 带 `no-resolve`），不再使用会先解析域名的 `RULE-SET,LAN`。手册列出的 LAN 规则集还包括 `0.0.0.0/8`、`192.0.0.0/24`、`192.0.2.0/24` 和组播 `224.0.0.0/4`（[Rule Set](https://manual.nssurge.com/rules/ruleset.html)），「私有网络」分类没有这几段，它们按后面的规则处理。只有 `GEOIP,CN` 会先在本机解析域名；解析失败时 `dns-failed` 让请求直接走 `节点选择`。
- 组名与条目名冲突时追加 `_`，规则指向改名后的组。条目名中的 `,` 和 `=` 换成空格，因为 Surge 用它们分隔字段。
- 0.153.0 起 `Auto` 改名为 `自动选择`，`Mainland China` 由 `国内服务` 代替（还有模板中其他分类的组）。已导入的 Surge 下次更新配置后，这些组里原来的手动选择恢复为默认值。

## 模板快照

创建或编辑时保存：

```json
{
  "name_prefix": "",
  "host": null,
  "node_tags": ["prod"],
  "udp": true,
  "relay_entries": true,
  "all_proxy": false,
  "pool": [],
  "upstreams": []
}
```

- `name_prefix`：客户端显示名前缀，0..64 字节。
- `host`：覆盖所有条目的连接地址，用于 NAT 或统一域名；留空时优先使用规则的 `advertise`，其次使用具体监听 IP。通配监听且没有 `advertise`/`host` 的规则会被跳过。
- `node_tags`：只包含带任一标签的节点；空数组表示全部活动节点。
- `udp`：在客户端侧声明 UDP；实际能否使用还取决于规则协议和客户端。
- `relay_entries`：是否把所有者的中转规则（Shadowsocks 入站和受管协议入口）列为条目，客户端会看到这些中转节点的地址和名称。`false` 时订阅只含 `pool` 和 `upstreams` 中的节点，适合一个账号为每位使用者各建一条只含其自己节点的订阅；这时 `name_prefix`、`host` 和 `node_tags` 不起作用。面板新建订阅默认「面板中转节点 → 不包含」（`false`），只有选择「包含」才是 `true`，前缀、地址和标签这几项也只在选择「包含」后显示。接口省略这一项时为 `true`，与旧版本相同，已有订阅不变。
- `all_proxy`（默认 `false`）：0.153.0 起由订阅的分流模板决定，接口不用再写：选择「全部走代理」模板时控制器把它存为 `true`，选择其他模板时存为 `false`，让回退后的 0.152.0 照样按全部走代理下发。0.153.0 之前存为 `true` 的订阅按「全部走代理」模板处理。见「[分流模板](#分流模板)」。
- `pool`：从节点池勾选的节点，见「节点池」。
- `upstreams`：直接写在订阅里的节点（节点池出现前的写法），见「你自己的节点与代理链」。
- 取默认值的 `relay_entries`、`all_proxy` 和空的 `pool`、`upstreams` 不写入记录，读取时省略它们等于默认值。
- 端口段规则会展开为每个端口一个条目，`advertise` 端口按偏移递增，名称带端口后缀。超过 65535 的偏移会被跳过。

模板在创建或编辑时作为记录的一部分保存（轮换不改变模板）；节点之后改名、改标签或改地址不会重写已生成的订阅内容，只有重新渲染（客户端再次拉取）时才按当前节点配置生成。这使“模板快照”与实时节点状态有明确边界：快照保存的是显示选项，不冻结节点地址。

## 节点池

用户自己的 Shadowsocks 和 SOCKS5 节点先加入节点池，各订阅再勾选。订阅只保存节点池 id 和连接方式，不复制节点：在节点池中修改服务器、端口、密码或到期日后，所有勾选它的订阅在客户端下次拉取时都使用新设置，订阅链接不变。

- **面板**：左侧菜单「客户端订阅」下面的「节点池」，或订阅页的「节点池」按钮。「添加节点」逐个填写，也可以粘贴一条 `ss://` 或 `socks5://` 链接后点「填入」；「批量导入」每行粘贴一条链接，名称与已有节点重复时自动编号，有一行无法识别就全部不导入。表格的「用在这些订阅」一列列出勾选它的订阅，以及这些订阅中经它连接的节点。每行的「复制」打开填好的添加表单，光标在端口上：类型、服务器、端口、加密方式、用户名、密码和到期日与原节点相同，名称像批量导入那样编号（`名称 2`、`名称 3`……取第一个节点池里没有的）；点「加入节点池」才保存，副本是一个新节点，不在任何订阅里，需要时再到订阅里勾选。
- **一个地址多个端口**：添加和复制表单的端口可以填多个，用逗号或空格分隔，连续的写成范围，例如 `8388, 8389 9000-9003`，一次最多 100 个。每个端口一个节点，名称为 `名称 (端口)`。
- **添加前的确认列表**：一次添加多个节点、名称需要编号，或有与已有节点相同的节点时，表单先列出「确认要添加的 N 个节点」，只添加勾选的。类型、服务器（不区分大小写）、端口、加密方式、用户名和密码都与你节点池里已有的节点或同一批里前面的节点相同时，算作重复：默认不勾选，并写明与哪个节点相同；只有要经不同的前置节点连接同一出口时才需要勾选。改动表单后列表重新生成。批量导入使用同一个列表。
- **订阅表单**的「节点（从节点池勾选）」：勾选要下发的节点，再为每个节点选择客户端怎样连到它：直连，或经本订阅勾选的另一个节点。勾选 SOCKS5 节点时，连接方式自动设为第一个勾选的 SS 节点（没有时为直连），可以改；只有包含面板中转节点时才能选「经中转节点」。

模板的 `pool` 每项为 `{"id": "<节点池 id>", "via": …}`，`via` 必填：`"direct"`（直连）、`"relay"`（经中转条目）或 `{"proxy": "<节点池 id>"}`（经本订阅勾选的另一个节点）。含义与生成结果见下方「你自己的节点与代理链」，只是前置节点写节点池 id 而不是名称。

```json
"pool": [
  {"id": "6f1c2a…", "via": "direct"},
  {"id": "0b9e47…", "via": {"proxy": "6f1c2a…"}}
]
```

- 节点池中的节点与 `upstreams` 中的节点字段相同（`name`、`type`、`server`、`port`、`method`、`username`、`password`、`expires_at_ms`），校验也相同，但不带 `via`（带了返回 400）：连接方式由每个订阅自己选。
- 每个用户的节点池最多 500 个节点，名称在本人的节点池中不能重复；一个订阅最多勾选 64 个，同一个节点只能勾选一次。直接写在订阅里的节点仍然最多 8 个。
- 可见范围与订阅相同：系统管理员看到全部节点；租户管理员看到本租户中系统管理员以外用户的节点；其他用户只看到自己的。节点总是加入添加者本人的节点池。订阅只能新勾选保存者看得到的节点；别人编辑订阅时，原有的勾选即使他看不到也原样保留（面板显示为「其他管理员添加的节点」）。
- 保存订阅时检查勾选：节点必须存在，名称不能与本订阅直接写入的节点相同，经其他节点连接时前置节点也必须勾选，不能成环。不满足时返回 400，记录不变。
- **删除**：没有订阅勾选的节点直接删除。仍被勾选时 `DELETE` 返回 409 并列出这些订阅；加 `?force=true` 时先从这些订阅中去掉它再删除。面板先列出受影响的订阅和经它连接的节点，确认后才删除。
- 经已删除节点连接的节点**不会改为直连**：它被跳过，预览的 `skipped` 写明 `the proxy it dials through is not in this subscription; choose again how clients reach it`（多级时逐级跳过），客户端下次更新订阅时它消失，直到在订阅中重新选择连接方式；订阅列表对这样的订阅显示提醒。节点池中的节点改名后与本订阅直接写入的节点重名时同样跳过（`another proxy of this subscription has the same name`）。跳过条目的 `rule_id` 为 `pool:<id>`。
- 到期：`expires_at_ms` 对所有勾选它的订阅生效，到期后不再下发，经它连接的节点一并跳过。
- 删除账号前须先删除该账号的节点池节点，否则返回 409。
- 审计动作 `subscription.pool.create`、`subscription.pool.update`、`subscription.pool.delete`；详情只记名称和类型，删除时另记受影响的订阅数，不记密码。

## 你自己的节点与代理链

模板可带 `pool`（从节点池勾选的节点，见上一节）和 `upstreams`（直接写在订阅里的节点，最多 8 个，节点池出现前的写法）：都是用户自己的 Shadowsocks 或 SOCKS5 节点。订阅为每个节点生成一个客户端条目，`via` 决定客户端怎样连到它。代理链由客户端组装，Relay 节点的配置不变。下面以 `upstreams` 为例，勾选的节点生成的内容相同。

```json
"upstreams": [
  {"name": "香港 SS", "type": "shadowsocks", "server": "hk.example.net", "port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "…", "via": "direct"},
  {"name": "美国家宽", "type": "socks5", "server": "198.51.100.20", "port": 1080, "username": "alice", "password": "…", "via": {"proxy": "香港 SS"}, "expires_at_ms": 1814371200000},
  {"name": "Office", "type": "socks5", "server": "203.0.113.9", "port": 1080}
]
```

上例中客户端先连「香港 SS」，再经它连「美国家宽」：客户端 → 香港 SS → 美国家宽 → 网站，网站看到的是美国家宽的 IP。「Office」省略了 `via`，经中转节点连接。

| `via` | 客户端怎样连到这个节点 |
| --- | --- |
| 省略 | 经本订阅的中转条目（选择组 `中转节点`）：客户端 → 中转节点 → 你的节点 → 网站。这是 `via` 出现前的行为 |
| `"direct"` | 客户端直接连接，与普通节点一样；其他节点可以经它连接 |
| `{"proxy": "<名称>"}` | 先经本订阅中名为 `<名称>` 的另一个节点（前置节点），例如 SOCKS5 出口经前置的 SS 节点。前置节点自己的 `via` 照样生效，因此可以多级 |

- `name`：1..64 字节，不能重复，不能叫 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE` 或 `GLOBAL`（不区分大小写，客户端保留这些策略名）；与中转条目同名时按现有规则追加 ` #2` 等后缀。
- `type`：`socks5` 的用户名和密码要么同时填写，要么都省略，不能带 `method`；`shadowsocks` 必须带 `method` 和 `password`，不能带 `username`，2022 方式的密钥按方法长度校验。
- `server` 与模板 `host` 使用同一校验；`port` 为 1..65535；用户名和密码 1..255 字节，不含控制字符。
- `via.proxy` 必须是本订阅的另一个节点；经自身或成环（A 经 B、B 经 A）的模板被拒绝（400）。
- `expires_at_ms`（可选，Unix 毫秒）：从这一刻起该节点不再下发，预览写明 `this proxy has expired`；客户端下次更新订阅时它消失。面板按日期填写，取浏览器时区中该日结束时（次日 0 点）。

| 格式 | 你的节点 |
| --- | --- |
| `sing_box` | `socks`（`version: "5"`）或 `shadowsocks` 出站，`detour` 指向前置节点或选择器 `中转节点`；直连的节点不写 `detour` |
| `clash` | `type: socks5` 或 `ss`，`dialer-proxy` 指向前置节点或 `中转节点`；直连的节点不写 `dialer-proxy` |
| `surge` | `socks5` 或 `ss` 行，`underlying-proxy=` 指向前置节点或 `中转节点` |
| `v2ray`、`shadowrocket` | 分享链接无法表达代理链，也没有 SOCKS5：不是直连的节点（经中转条目或其他节点连接）和全部 SOCKS5 节点列入 `skipped` 并写明原因；直连的 Shadowsocks 节点照常输出 |

客户端列表的顺序和默认选择：

- 主组 `节点选择` 依次列出经其他节点连接的节点、直连的你的节点、中转条目；客户端默认使用第一项，所以有代理链时默认就走代理链。
- 只有某个节点经中转条目连接时才多一个选择组 `中转节点`，只包含中转条目，用来选择链的第一跳。组名与条目名冲突时追加 `_`。
- 前置节点总在经它连接的节点之前生成。前置节点被跳过时（到期、格式无法表达等），经它连接的节点一并跳过（`dials through “…”, which is left out of this subscription`），不会改为直连出口。
- 经中转条目连接的节点在没有任何中转条目时跳过（`no relay node entry to connect through`），例如关闭了 `relay_entries`。Surge 无法表示用户名或密码中的逗号，这类节点在 Surge 格式中跳过。

注意事项：

- 经中转条目连接的节点必须能从中转节点访问。节点入站默认拒绝内网和回环目的地（`allow_private_destinations: false`）。
- 节点凭据保存在节点池（直接写在订阅里的节点随订阅记录保存），和中转条目的密钥一样出现在生成内容中：任何持有订阅链接的人，以及能看到该节点或预览该订阅的管理员，都能读到它们。
- 勾选的节点在节点池中编辑，直接写在订阅里的节点随订阅一起编辑（见「编辑订阅」）；两种都不改变链接。
- sing-box 的 `detour` 会让该出站的其他拨号字段失效，所以经其他节点连接的条目不写 `udp_fragment`。UDP 能否经整条链转发取决于客户端和节点本身。
- 客户端各自组装代理链：mihomo（Clash Verge 的内核）读取 `dialer-proxy`，已在下方「验证」的真实 mihomo 和 sing-box 测试中走通。Shadowrocket 自己的节点数据也用 `dialer-proxy` 字段表示代理链（[社区使用手册](https://lowertop.github.io/Shadowrocket/)「订阅节点筛选 · 批量整理」）。用户在 iPhone 上导入 0.152.0 的 Clash 订阅后确认：SOCKS5 出口的 ⓘ 中「代理通过」就是订阅里选的前置 SS 节点，即 Shadowrocket 按名称建立了代理链；经代理链访问时网站看到的是否为出口的 IP（例如打开 ip.sb）尚未检查。该手册还说明，Shadowrocket 在代理链的前置节点缺失时默认跳过前置节点、直接连接出口（`close-if-proxy-chain-missing`），所以导入后应在出口节点的 ⓘ 中确认「代理通过」是前置节点。
- 不含 `upstreams` 和 `pool` 的记录序列化结果不变，旧版本仍可读取。模板和节点拒绝未知字段：0.141.5 及更早版本不认识 `upstreams`，0.151.0 及更早版本不认识 `pool`、`via`（省略除外）、`expires_at_ms`、`relay_entries: false` 和 `all_proxy: true`。只要存在一条用到这些字段的订阅（包括勾选了节点池节点的订阅），旧版本的订阅列表接口就会整体报错，该订阅链接也无法渲染。回退前先删除这些订阅，或把它们改回旧版本认识的设置。节点池本身保存在 `subscription_pool:<id>`，旧版本只读取 `subscription:*`，不会读到它们；回退后它们留在数据库中，再升级即恢复。订阅的 `note` 不在模板中，旧版本读取时忽略它。
- 0.153.0 的订阅记录多一个可选字段 `routing`（所选分流模板的 id），模板快照没有新字段。订阅记录不拒绝未知字段，0.152.0 读取时忽略 `routing`；分流模板和默认模板保存在 `subscription_routing:*`、`subscription_routing_default:*`，0.152.0 不读取。回退到 0.152.0 后：选「全部走代理」的订阅照样全部走代理（`all_proxy` 随模板保存），其他订阅改用 0.152.0 固定的规则分流（去向与「精简规则」相同，域名列表较短）。0.152.0 改写一条订阅记录时会丢掉 `routing`：客户端每次更新订阅都会改写（记录用量），在面板中修改或轮换订阅也会。所以再升级后，回退期间被更新、修改或轮换过的订阅改用所有者的默认模板（选「全部走代理」的仍是全部走代理），原来选了其他模板的要重新选择；回退期间没有被改写的订阅保留所选模板。自建模板和默认模板留在数据库中，再升级即恢复。这些已用 0.152.0 程序打开 0.153.0 的数据验证：0.152.0 正常启动、列出订阅、下发链接；客户端更新后所选模板丢失、再升级后跟随默认模板，「全部走代理」保留。修改和轮换按 0.152.0 的代码推断，同样先读出再整条写回记录。

## 分流模板

分流模板决定 Clash、sing-box 和 Surge 格式里哪些网站直连、哪些走代理。同一个模板在三种格式中生成同样的规则、同样的顺序。`shadowrocket` 和 `v2ray` 格式是分享链接列表，不带规则；要在 Shadowrocket 里用这些规则，导入 `clash` 格式，见「[导入客户端](#导入客户端)」。

**面板**：左侧菜单「客户端订阅」下面的「分流模板」，或订阅页的「分流模板」按钮。

- 表格列出每个模板的规则摘要和用它的订阅（包括跟随默认模板的订阅）。
- 「预览」用示例节点生成 Clash、sing-box 或 Surge 内容：「示例 SS」作为前置节点，「示例 SOCKS5」经它连接。
- 编辑窗口勾选分类、为每个分类选择去向，再添加自定义规则；窗口底部「预览生成内容」显示未保存的修改会生成什么。
- 订阅表单的「分流模板」为这条订阅选择模板。留在「默认模板」时跟随所有者的默认模板。订阅列表在每条 Clash、sing-box、Surge 订阅下显示它用的模板。

内置三个模板，不能修改，可以「复制」后修改：

| 模板 | id | 直连 | 单独成组、默认走 `节点选择` |
| --- | --- | --- | --- |
| 均衡规则（推荐） | `balanced` | 私有网络、国内服务 | AI、YouTube、Google、Telegram、GitHub |
| 精简规则 | `minimal` | 私有网络、国内服务 | AI |
| 全部走代理 | `all_proxy` | 私有网络 | — |

没有设置默认模板的用户使用 `balanced`。精简规则的去向与 0.152.0 的规则分流相同：私有网络和中国大陆直连，AI 走 `节点选择`。不同之处是 AI 和国内网站的域名列表更长（26 和 137 条，0.152.0 为 18 和 38 条），中国大陆的分组从 `Mainland China` 改名为 `国内服务`。在所有模板中，不匹配任何规则的网站都走 `节点选择`。

### 分类与去向

模板从 12 个分类中勾选。分类按下表的顺序匹配，排在前面的优先，例如 `gemini.google.com` 属于 AI 而不属于 Google。

| 分类 | id | 例子（规则条数） |
| --- | --- | --- |
| 私有网络 | `private` | `.local`，局域网、回环、链路本地和 CGNAT 地址（10） |
| AI | `ai` | openai.com、chatgpt.com、claude.ai、gemini.google.com（26） |
| YouTube | `youtube` | youtube.com、youtu.be、ytimg.com、googlevideo.com（9） |
| Google | `google` | google.com、googleapis.com、gstatic.com（33） |
| Telegram | `telegram` | telegram.org、t.me，以及 Telegram 公布的服务器地址（26） |
| GitHub | `github` | github.com、githubusercontent.com（11） |
| 微软服务 | `microsoft` | microsoft.com、microsoftonline.com（31） |
| 苹果服务 | `apple` | apple.com、icloud.com（15） |
| 社交媒体 | `social` | twitter.com、x.com（43） |
| 流媒体 | `streaming` | netflix.com 等（46） |
| 游戏平台 | `gaming` | steampowered.com 等（33） |
| 国内服务 | `china` | `.cn`、baidu.com、qq.com 等常见中国大陆网站（137），以及中国大陆 IP |

去向（`target`）：

| 去向 | 含义 |
| --- | --- |
| `"direct"` | 直连，不经过代理 |
| `"main"` | `节点选择`：客户端里当前选中的节点或代理链 |
| `"auto"` | `自动选择`：客户端测速后，在客户端直接连接的节点中选最快的；这样的节点少于两个时改用 `节点选择`，见下 |
| `{"proxy": "<名称>"}` | 本订阅的某个节点，按节点池中的名称或客户端条目名查找。订阅里没有这个节点时改用 `节点选择`，预览的 `skipped` 写明，`rule_id` 为 `routing:<分类 id>` 或 `routing:rule:<序号>` |

除私有网络外，每个勾选的分类在客户端里是一个选择组，组名就是分类名，例如 `AI`、`YouTube`、`国内服务`。组里第一项是模板选的去向，客户端里还可以改选 `节点选择`、`自动选择`（有这个组时）、`DIRECT` 或任一节点。没勾选的分类没有组，这些网站走 `节点选择`。

`自动选择` 只在订阅里有两个以上客户端直接连接的条目（直连的你的节点和中转条目；经其他节点连接的不算）时生成：只有一个时，测速只会选中它自己。没有这个组时，Clash、Surge 和 sing-box 配置里都不出现它（Surge 同时不生成 `Fallback`），指向它的去向，包括模板里选了 `自动选择` 的分类和自定义规则，一律改为 `节点选择`：配置引用不存在的组时，客户端整份配置都无法加载。0.154.0 之前这样的订阅也带 `自动选择`；已导入的客户端下次更新后它消失，组里原来选中的 `自动选择` 回到默认项。

**自定义规则**排在所有分类之前，从上到下第一条匹配的生效，每个模板最多 500 条：

- `domain`：域名及其子域名（`DOMAIN-SUFFIX`）。保存时转为小写，去掉开头的 `*.` 或 `.`。
- `keyword`：域名中包含这段文字（`DOMAIN-KEYWORD`），只能用字母、数字、`.`、`-`、`_`。
- `ip_cidr`：IP 地址或网段（`IP-CIDR`，带 `no-resolve`），只匹配直接连 IP 的连接。单个地址保存为 `/32` 或 `/128`。

值不合法时返回 400，记录不变。

### 兼容性

- 模板的规则只用 Shadowrocket 也能读取的规则类型（[社区使用手册](https://lowertop.github.io/Shadowrocket/)「规则」）：`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`GEOIP`，以及 Clash 的 `MATCH`、Surge 的 `FINAL`。Clash 格式中 IPv6 网段同样写作 `IP-CIDR`，mihomo 和 Shadowrocket 都接受；Surge 格式写作 `IP-CIDR6`。`IP-CIDR` 规则都带 `no-resolve`，只有下面的 `GEOIP,CN` 不带。
- 不使用 `rule-providers`、远程规则集或 Surge 的 `RULE-SET,LAN`，客户端第一次启动时不需要下载规则。Surge 只保留内置的 `RULE-SET,SYSTEM`。`GEOSITE` 只给确认自带 geosite.dat 的 mihomo 客户端，见「[更多国内网站按域名直连](#更多国内网站按域名直连)」。
- **中国大陆 IP**：Clash 和 Surge 用 `GEOIP,CN`，排在所有域名规则之后。它是唯一会先在本机解析域名的规则，常见国内网站已由域名规则直连。`GEOIP` 需要客户端自带的 IP 数据库。Clash Verge 启动时把资源目录里的 `Country.mmdb` 复制到应用数据目录（[`init_resources`](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src-tauri/src/utils/init.rs)），再用 `-d` 把这个目录交给内核（[`start_core_by_sidecar`](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src-tauri/src/core/manager/state.rs)）；这是读源码得出的，尚未在 Clash Verge 应用中实测。Surge 和 Shadowrocket 也自带。单独运行的 mihomo 找不到数据库时会从 GitHub 下载，下载失败就无法启动。
- **sing-box** 没有内置 IP 数据库，规则集又要下载，所以模板把 APNIC 公布的中国大陆网段直接写进配置的 `ip_cidr`。当前为 5,499 条 IPv4 和 2,019 条 IPv6，由 `scripts/update_china_ips.py` 生成到 `crates/relay-platform/src/subscription/china_ips.txt`。这条规则只匹配直接连 IP 的连接：sing-box 的规则不解析域名，因为 `resolve` 动作会把域名换成 IP 再交给代理，出口节点就拿不到域名了。
- sing-box 格式 0.153.0 起带同样的规则：`route.rules` 按模板顺序排列，连续同一去向的规则合成一条（同一条规则中域名、关键字和网段任一匹配即生效），`final` 为 `节点选择`，直连出站名为 `DIRECT`。0.152.0 及更早版本的 sing-box 订阅没有规则，所有流量都走第一个出站。
- 客户端自己的出站模式仍然优先。Clash Verge 用应用内的模式设置代替配置中的 `mode`（[源码 `HANDLE_FIELDS`](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src-tauri/src/enhance/field.rs)）；Shadowrocket 只在「全局路由」为「配置」时使用配置文件的规则。

### 默认模板、修改与删除

- 每个用户可以把任一模板设为自己的默认模板。没有单独选择模板的订阅跟随**所有者**的默认模板。
- 修改模板后，所有用它的订阅在客户端下次更新时生效，链接不变。
- 删除仍在使用（被订阅选择或被某个用户设为默认）的模板时返回 409 并列出这些订阅。加 `?force=true` 后，选择它的订阅改为跟随默认模板，把它设为默认的用户恢复 `balanced`。面板在确认框中先列出受影响的订阅。
- 订阅选择的模板被删除、而记录还指向它时（例如回退后再升级），按默认模板生成，预览的 `skipped` 写明（`rule_id` 为 `routing`）。
- 模板属于创建者，可见范围与节点池相同。每人最多 100 个，名称在本人的模板中不能重复。删除账号时一并删除他的模板和默认设置。只读账号不能创建、修改、删除模板，也不能设置默认。审计动作 `subscription.routing.create`、`subscription.routing.update`、`subscription.routing.delete`、`subscription.routing.default`。
- 订阅记录的 `routing` 保存所选模板的 id，省略表示跟随默认模板。选择「全部走代理」时，控制器同时把模板快照的 `all_proxy` 存为 `true`，选择其他模板时存为 `false`，这样回退到 0.152.0 的控制器照样按全部走代理下发。0.153.0 之前 `all_proxy: true` 的记录按「全部走代理」处理。

### 在手机和电脑上检查分流

- **Shadowrocket（小火箭）**：在「配置」页找到「测试规则」（也在「配置」→ 点配置文件 →「编辑配置」→「测试规则」），它按当前配置显示一个请求匹配的规则和最终策略（[社区使用手册](https://lowertop.github.io/Shadowrocket/)「测试规则」）。`baidu.com` 和 `qq.com` 应该直连：策略是 `国内服务` 组，它默认选 `DIRECT`；`google.com`、`youtube.com`、`chatgpt.com`、`telegram.org` 应该走代理：策略是 `Google`、`YouTube`、`AI`、`Telegram` 组，它们默认选 `节点选择`。用「全部走代理」模板时，`baidu.com` 和 `qq.com` 也走 `节点选择`。也可以在「数据」→「代理」中打开「启用日志记录」，访问网站后回到这一页，查看每个请求匹配的规则和策略。
- **Clash Verge**：在浏览器中打开同样的网站，再看「连接」页每个连接的「规则」和「链路」两列。直连的网站链路以 `DIRECT` 结尾（例如 `国内服务` → `DIRECT`）；走代理的网站链路显示经过的分组和节点，经代理链的连接还会显示前置节点。再打开 `eastmoney.com`（东方财富，不在「国内服务」分类里）：规则应是 `GEOSITE`，链路以 `DIRECT` 结尾（见「[更多国内网站按域名直连](#更多国内网站按域名直连)」）。

## DNS

0.153.0 起 Clash、sing-box 和 Surge 订阅带 DNS 设置：直连的网站（例如国内网站）用国内的加密 DNS 解析；走代理的网站由节点解析；其余查询也加密，运营商既看不到也无法篡改。所有分流模板的 DNS 设置相同，面板没有 DNS 选项。服务器都按 IP 写，客户端不需要先解析 DNS 服务器的域名，也不下载任何数据文件。

| 服务器 | 地址（DNS over HTTPS） | 用途 |
| --- | --- | --- |
| 阿里 DNS、腾讯 DNSPod | `https://223.5.5.5/dns-query`、`https://1.12.12.12/dns-query` | 国内：直连的网站和节点服务器的域名，直接连接 |
| Cloudflare、Google | `https://1.1.1.1/dns-query`、`https://8.8.8.8/dns-query` | 国外：经 `节点选择` 连接，只有 mihomo 和 sing-box 用 |

四个服务器的证书都列有这些 IP，按 IP 连接时客户端照常校验证书。在中国大陆以外的服务器上用 mihomo 实测都能解析，尚未在中国大陆的网络中实测。

### Clash：只给 mihomo 客户端

公开链接按请求的 `User-Agent` 判断客户端是否运行 mihomo，含以下任一段（不区分大小写）时是：`clash-verge`（Clash Verge Rev 发送 `clash-verge/v2.5.10`，见[源码](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/utils/network.rs#L252)；FlClash 的 `FlClash/v0.9.5 clash-verge Platform/android` 也含这一段）、`flclash`、`clashmetaforandroid`（Clash Meta for Android）、`clash.meta` 或 `mihomo`（mihomo 内核自己拉取时）。这些客户端的 Clash 配置末尾加上 `dns`，规则中多一段按域名直连的国内网站（见「[更多国内网站按域名直连](#更多国内网站按域名直连)」）。其他客户端收到的配置没有这两部分，包括：

- **Shadowrocket**：不开源，官方更新说明只提到它导入 Clash 配置时读取 `dns.fake-ip-filter`（[官方频道](https://t.me/ShadowrocketNews/420)），其余键怎么处理没有文档，所以不给它。打开「隐藏用户代理」后它发送浏览器的 User-Agent，同样不给。
- Clash Nyanpasu（`clash-nyanpasu/…`）等可能运行其他内核的客户端。

```yaml
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
  - +.lan
  - +.local
  - +.msftconnecttest.com
  - +.msftncsi.com
  - time.*.com
  - ntp.*.com
  - +.ntp.org
  - +.stun.*.*
  - +.stun.*.*.*
  - localhost.ptlogin2.qq.com
  nameserver:
  - https://1.1.1.1/dns-query#节点选择
  - https://8.8.8.8/dns-query#节点选择
  proxy-server-nameserver:
  - https://223.5.5.5/dns-query
  - https://1.12.12.12/dns-query
  direct-nameserver:
  - https://223.5.5.5/dns-query
  - https://1.12.12.12/dns-query
  # 只给自带 geosite.dat 的客户端，见「更多国内网站按域名直连」
  nameserver-policy:
    geosite:cn:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
```

各项的作用（[mihomo 文档](https://wiki.metacubex.one/en/config/dns/)）：

- 走代理的网站：域名原样交给节点，由出口节点解析，本机不查询。
- 直连的网站：mihomo 连接前用 `direct-nameserver` 解析，即国内加密 DNS。这个键是 mihomo [v1.18.10](https://github.com/MetaCubeX/mihomo/releases/tag/v1.18.10) 加的，更早的版本不认识它，改用 `nameserver`。
- 节点服务器的域名：用 `proxy-server-nameserver` 解析，即国内加密 DNS，直接连接，不经代理。
- 不在任何分流列表里的网站：`GEOIP,CN` 规则要先知道 IP，mihomo 用 `nameserver` 查一次，经 `节点选择` 发往国外加密 DNS；是中国大陆 IP 就直连，否则走 `节点选择`。没有列出的国内网站如果查到海外 CDN 的地址，会走代理，所以 mihomo 客户端另有一段按域名直连的国内网站（见下）。「全部走代理」没有 `GEOIP,CN`，不查。
- `enhanced-mode: fake-ip`：TUN 模式下应用查 DNS 时立即得到 `198.18.0.0/16` 内的占位地址，mihomo 再按域名决定去向，走代理的网站在本机完全不查询。`fake-ip-filter` 列出需要真实地址的名字：局域网（`.lan`、`.local`）；Windows 判断是否联网时解析的两个域名，拿到占位地址时 Windows 会显示「无 Internet」；时间服务器（`time.*.com`、`ntp.*.com`、`.ntp.org`）；STUN 服务器（`stun.` 后面再有两到三级的域名，及其子域名），通话、视频和游戏用它探测网络、建立直连；以及 QQ 网页快捷登录访问本机程序用的 `localhost.ptlogin2.qq.com`。后三类也在 Clash Verge 自己的默认列表里（[`init.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/utils/init.rs#L333-L428)）。`*` 只代表一级，`+.` 包括域名本身和所有子域名。这个列表替换 mihomo 默认的列表。
- `ipv6: false`：mihomo 的 DNS 服务（TUN 模式下接管的应用查询）对 AAAA 查询返回空结果，与 mihomo 的默认值相同。这不等于只用 IPv4：`dns.ipv6` 只影响 DNS 服务的应答（[`middleware.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/dns/middleware.go#L199-L208)）；直连的网站和节点服务器的域名由 mihomo 自己解析，是否用 IPv6 由顶层的 `ipv6` 决定（[`executor.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/hub/executor/executor.go#L396)），订阅不写这个键，mihomo 默认是 `true`。Clash Verge 还会改写这两项，见下。
- `#节点选择` 是主组名；主组因与条目重名而改名时，这里一起改。

#### 更多国内网站按域名直连

0.154.0 起 mihomo 客户端的 Clash 配置在 `GEOIP,CN` 之前多一段规则，按域名认出远多于「国内服务」分类（137 条）的中国大陆网站，去向与 `GEOIP,CN` 相同，也就是 `国内服务` 组；「全部走代理」没有这一段。这些网站按域名直连、用国内加密 DNS 解析，不再为判断 IP 先到国外查一次；不在其中的网站照旧按 `GEOIP,CN` 处理。分类和自定义规则排在前面，先生效。Shadowrocket 等其他客户端，以及 sing-box 和 Surge 格式，规则不变。

| 客户端 | 收到的规则 |
| --- | --- |
| Clash Verge Rev 2.0.2 及以上（`clash-verge/v2.0.2`）、FlClash 0.8.9 及以上（`FlClash/v0.8.9 …`）、Clash Meta for Android 2.9.0 及以上（`ClashMetaForAndroid/2.9.0.Meta`） | 一条 `GEOSITE,cn,国内服务`；`dns` 另加 `nameserver-policy`，mihomo 自己解析 `geosite:cn` 中的域名时（例如 `fake-ip-filter` 里国内的 STUN 服务器）也用国内加密 DNS |
| 其他 mihomo 客户端：上面三个应用更早的版本、mihomo 内核自己拉取 | 直接写在配置里的 6,353 条 `DOMAIN-SUFFIX` 规则，配置因此多约 260 KB |

- `GEOSITE,cn` 用客户端自带的 geosite.dat，三个应用都在内核加载配置之前把它复制到内核的目录，不需要下载。它们当前版本所带文件的 `cn` 分类都有 11 万多条域名。
  - Clash Verge Rev 打包 MetaCubeX/meta-rules-dat 的文件（[`prebuild.mjs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/scripts/prebuild.mjs#L705-L709)），启动时先复制、再启动内核（[`init.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/utils/init.rs#L507-L547)、[`resolve/mod.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/utils/resolve/mod.rs#L54-L98)），服务模式下再复制到服务的运行目录。2.0.0 和 2.0.1 在 Linux 上不复制（[`init.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.0.0/src-tauri/src/utils/init.rs#L196-L201)）；1.x 的 User-Agent 与原版 Clash Verge 相同，原版可以选用 Clash Premium 内核。这些版本按列表处理。
  - FlClash 从 0.8.9 起打包，初始化内核前复制（[`controller.dart`](https://github.com/concord-net/FlClash/blob/v0.9.5/lib/core/controller.dart#L39-L84)）。它的 0.9.5-rs 测试版改用另一个内核 Concord，同样自带并复制这个文件、能读取 `GEOSITE` 规则，未实测。
  - Clash Meta for Android 从 2.9.0 起打包，应用的每个进程启动时先复制（[`MainApplication.kt`](https://github.com/MetaCubeX/ClashMetaForAndroid/blob/v2.11.37/app/src/main/java/com/github/kr328/clash/MainApplication.kt#L23-L81)）。
- mihomo 找不到 geosite.dat 时先下载（默认从 GitHub，[`init.go`](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/component/geodata/init.go#L71-L115)），下载失败时整份配置无法加载：断网时 `mihomo -t` 报 `can't initial GeoSite`，判定配置无效。所以只给确认自带这个文件的版本，认不出版本号时按列表处理。用户自己换掉 geosite.dat（Clash Meta for Android 的「导入 GeoSite 数据库」，或在 FlClash「资源」页改了下载地址后同步），而新文件没有 `cn` 分类时，配置同样无法加载。
- 列表来自 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 的 `cn` 列表（MIT 许可），由 `scripts/update_china_domains.py` 生成到 `crates/relay-platform/src/subscription/china_domains.txt`：只取匹配域名及其子域名的 `domain:` 规则，去掉标为 `@!cn`（在中国大陆没有接入点）的、`full:`、`keyword:`、`regexp:` 规则，以及上级域名已在列表里的子域名。文件开头记录来源提交；更新时重新运行脚本，核对差异后提交。

Clash Verge（以 v2.5.10 源码为准）：

- 「DNS 覆写」默认关闭（[`verge.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/config/verge.rs#L422)），订阅的 `dns` 原样生效。订阅的 `dns` 含非空的 `proxy-server-nameserver`、`proxy-server-nameserver-policy` 或 `nameserver-policy` 时，即使打开了 DNS 覆写，Clash Verge 也对这个订阅关闭它并提示「检测到当前订阅包含自定义 DNS 配置，已自动关闭 DNS 覆写。」，除非用户确认对这份设置继续覆写（[`dns.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/config/dns.rs#L19-L23)）。本订阅含 `proxy-server-nameserver`，给自带 geosite.dat 的版本还含 `nameserver-policy`。
- 打开 DNS 覆写时 Clash Verge 会问「是否开启 DNS 覆写？」，**不要选「仍然开启」**。选了以后，Clash Verge 自己 DNS 设置中有值的键整体替换订阅的同名键（[`enhance/mod.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/enhance/mod.rs#L828-L856)）。按它的默认设置，`nameserver` 换成以明文的 `8.8.8.8` 开头的列表（[`init.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/utils/init.rs#L364-L381)），直接发出、不经代理，运营商能看到也能篡改这些查询；`fake-ip-filter`、`default-nameserver` 等同样换成它的，`dns.ipv6` 变为 `true`。订阅的 `nameserver-policy`、`proxy-server-nameserver` 和 `direct-nameserver` 保留。这个选择按指纹记住：订阅 id 加上面三个键的值（[`dns.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/config/dns.rs#L19-L76)）。0.154.0 给 Clash Verge 的 `dns` 加了 `nameserver-policy`，指纹随之改变，以前选过「仍然开启」的，下次更新订阅后 Clash Verge 会再次自动关闭覆写并显示上面的提示。
- IPv6：Clash Verge 不用订阅的顶层 `ipv6`，总是写入它自己「IPv6」开关的值（新安装默认打开，[`clash.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/config/clash.rs#L56-L114)；[`enhance/mod.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/enhance/mod.rs#L307-L328)）。系统代理模式下订阅的 `dns.ipv6: false` 原样生效。
- 系统代理模式：遵守系统代理的应用（例如浏览器）把域名交给 mihomo，按上面处理；不遵守系统代理的应用自己用系统 DNS，订阅管不到。
- TUN 模式：对 `fake-ip` 配置，Clash Verge 保持 `dns.enable: true`，把 `dns.ipv6` 改成与 Clash Verge 的 IPv6 设置相同（默认打开，这时应用也拿到 IPv6 的占位地址），IPv6 打开时补上 `fake-ip-range6`，不改 DNS 服务器（[`tun.rs`](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.10/src-tauri/src/enhance/tun.rs#L10-L55)）。

面板的订阅预览和分流模板预览显示 Clash Verge 收到的内容，并注明其他客户端收到的有什么不同。

### Surge

```ini
dns-server = system
encrypted-dns-server = https://223.5.5.5/dns-query, https://1.12.12.12/dns-query
```

Surge 只有一套解析。加密 DNS 默认直接连接、不经规则；设置了加密 DNS 后，`dns-server` 只用来检测网络和解析加密 DNS 地址中的域名，这里都是 IP（[Surge 手册](https://manual.nssurge.com/dns/doh.html)）。走代理的网站把域名交给节点；直连的网站和 `GEOIP,CN` 需要的查询都发往国内加密 DNS，运营商看不到。因此不在列表里的国外网站在判断是否中国大陆 IP 时，由国内 DNS 解析：运营商看不到，但阿里或腾讯能看到这个域名，结果也可能被污染；被污染的地址通常不在中国大陆，网站仍走代理。要让这类查询经代理到国外，只能让全部加密 DNS 跟随规则（`encrypted-dns-follow-outbound-mode`），国内网站也会到国外解析，所以不这样做。Surge 尚未在真实设备上验证。

### sing-box

```json
"dns": {
  "servers": [
    {"type": "https", "tag": "mainland", "server": "223.5.5.5"},
    {"type": "https", "tag": "abroad", "server": "1.1.1.1", "detour": "节点选择"}
  ],
  "final": "abroad"
},
"route": {"default_domain_resolver": "mainland", ...}
```

（实际输出中各键按字母顺序排列。）直连的网站和节点服务器的域名由 `mainland` 解析，不经代理；走代理的网站把域名交给节点；路由规则不解析域名（见「[兼容性](#兼容性)」）。其他途径进入 DNS 的查询，例如自己加上 TUN 入站后应用发出的查询，发往 `abroad`，经 `节点选择`。这种 DNS 服务器写法从 sing-box 1.12 开始，1.14 删除了旧写法；有两个以上 DNS 服务器而没有 `route.default_domain_resolver` 时 1.14 拒绝启动，所以这个格式需要 sing-box 1.12 或更新版本。

sing-box 的官方应用（SFI、SFA、SFM）用不了这个格式：它们原样运行订阅内容，而订阅没有入站（`inbounds`），应用能启动，但没有流量进入 sing-box。Hiddify、Karing、v2rayN、NekoBox、GUI.for.SingBox 只取其中的出站（`outbounds`），不用订阅的 `dns`。

### 在手机和电脑上检查 DNS

- **Clash Verge**：用这个订阅、选好节点后，在浏览器打开 [browserleaks.com/dns](https://browserleaks.com/dns)。列出的 DNS 服务器应该属于 Cloudflare、Google 或出口节点所在地的服务商，不应出现本地运营商（电信、联通、移动）的服务器。系统代理和 TUN 模式各看一次。打开过「DNS 覆写」的话，导入后会看到上面那条自动关闭的提示。
- **Shadowrocket**：DNS 设置与之前相同，这个页面可能仍显示运营商的 DNS：不在分流列表里的网站，Shadowrocket 判断 `GEOIP,CN` 时可能用本机 DNS 查询（未在真实设备上验证）。
- 国内网站照常直连：在 Clash Verge「连接」页，`baidu.com` 的链路以 `DIRECT` 结尾。

## 订阅域名

订阅链接默认使用打开面板时的地址（反向代理转发的 `Host`，加上 `X-Forwarded-Proto: https` 时用 `https`）。系统管理员可以设置一个专门的地址，例如 `https://sub.example.com`，此后新建和轮换的链接、Shadowrocket 二维码都使用它：

- 面板：**客户端订阅 → 订阅域名**，填写后保存；留空恢复默认。
- API：`GET /api/v1/subscriptions/settings` 返回 `{"link_base": "https://sub.example.com"}`（未设置时为 `null`），任何登录用户可读；`PUT` 同样的请求体修改，只有系统管理员可以，其他角色 403；`null` 或空白清除。审计动作 `subscription.link_base`。
- 格式：`https://` 或 `http://`，加主机名或 IP，可带端口，不能带路径、查询或用户名；末尾的 `/` 会去掉，主机名转为小写。不合格时 400。
- 设置只决定面板显示和返回的链接。已经发出的链接不变；令牌在哪个地址都能用，所以只要旧地址还能访问，旧链接照常工作。要让客户端改用新地址，对订阅点「轮换链接」并重新导入。
- 公开端点不检查请求的域名，Surge 托管配置第一行仍使用客户端实际访问的地址。

部署时还要做两件事，顺序不限，但链接要等两件都完成后才能打开：

1. **DNS**：在域名服务商处为这个主机名添加一条 A 记录，指向面板服务器的公网 IPv4；服务器有公网 IPv6 时再加一条 AAAA 记录。
2. **反向代理**：在面板服务器的 Caddy 中为这个域名加一个站点，只转发 `/sub/` 路径，其他路径返回 404，这样订阅域名上打不开面板和 API。Caddy 加载这段配置后自动申请 HTTPS 证书，需要 80 和 443 端口能从公网访问；DNS 还没生效时它会稍后重试。示例见 [`deploy/Caddyfile.example`](../deploy/Caddyfile.example)：

```caddyfile
sub.example.com {
    header {
        -Via
        -Server
    }
    handle /sub/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        respond 404
    }
}
```

`header` 一段去掉 Caddy 自己加的响应头：转发的响应里的 `Via: 1.1 Caddy` 和 404 响应里的 `Server: Caddy`。写在 `reverse_proxy` 里的 `header_down -Via` 去不掉 `Via`（Caddy 2.11.9 实测），要用站点级的 `header`。

Caddy 默认传递原始 `Host` 并追加 `X-Forwarded-For`、`X-Forwarded-Proto`。从 1b 起必须让控制器信任这台代理，否则来源限制看见的是代理地址，订阅链接和 Surge 自动更新地址也可能变成 HTTP。访问日志会记录带令牌的路径，见「数据与安全边界」。

## 导入客户端

创建或轮换链接时，接口在令牌之外返回完整链接和 Shadowrocket 用的二维码，面板在链接对话框中显示：

- `url`：`<订阅域名或请求地址>/sub/<令牌>`。
- `shadowrocket_url`：`sub://` 加链接的标准 Base64，再加 `#` 和 URL 编码的订阅名称，供 Shadowrocket 首页左上角的「扫码添加」使用。Shadowrocket 按标准 Base64 解码这一段，不接受 URL 安全的 `-`、`_`（见 [3x-ui #5001](https://github.com/MHSanaei/3x-ui/issues/5001)）。用户在 iPhone 上确认扫码后添加了订阅和其中的节点。
- `qr_svg`：`shadowrocket_url` 的二维码（SVG）。
- `shadowrocket_config_url`（只有 `clash` 格式）：`shadowrocket://config/add/<url>`，Shadowrocket 的链接方案「安装/使用 配置」（[社区使用手册](https://lowertop.github.io/Shadowrocket/)「URL-Schemes」）：把这条订阅作为配置导入并使用，节点和分流规则一起生效。
- `config_qr_svg`（只有 `clash` 格式）：`shadowrocket_config_url` 的二维码，用 iPhone 自带的「相机」扫描后在 Shadowrocket 中打开。这个链接和二维码尚未在真实设备上验证。

没有设置订阅域名、请求也没有可用的 `Host` 时，只返回 `subscription` 和 `token`。

- **Shadowrocket（小火箭）**：首页扫码后添加为订阅，导入的是节点；规则来自当前使用的配置文件，Shadowrocket 自带的 `default.conf` 已包含国内外主要网站的分流规则。要用本订阅的分流模板，导入为配置：用 iPhone 的「相机」扫面板显示的第二个二维码（`config_qr_svg`），或在 iPhone 上直接点「在小火箭中导入配置」；也可以手动在「配置」页右上角 ➕ 粘贴同一个链接、下载，再点它选「使用配置」。按[社区使用手册](https://lowertop.github.io/Shadowrocket/)「配置文件」，标准 Clash 链接同时导入配置和节点。用户在 iPhone 上确认手动导入可以完成；导入后各分类是否按模板分流，按「[在手机和电脑上检查分流](#在手机和电脑上检查分流)」检查，尚未在真实设备上逐条确认。
- **Clash Verge**：面板的「导入 Clash Verge」按钮打开 `clash://install-config?name=<名称>&url=<链接>`（[Clash Verge Rev URL Scheme](https://www.clashverge.dev/guide/url_schemes.html)）；名称放在前面，因为 Clash Verge 把 `url=` 之后的全部内容当作链接。也可以在 Clash Verge 的「订阅」页粘贴链接后点「导入」。

公开拉取的响应还带：

- `Content-Disposition: attachment; filename*=UTF-8''<订阅名称>`：Clash Verge 用它作配置名称。
- `profile-update-interval: 24`：建议客户端每 24 小时更新一次。

## 不暴露面板

面板新建的订阅默认只下发这条订阅里填写的节点，拿到链接的人看不出背后有中转面板：

- 内容只有这些节点，加上通用的分组、规则和公共 DNS 服务器（见「[DNS](#dns)」）。分组名是 `节点选择`、`自动选择`（有两个以上客户端直接连接的条目时）、分流模板各分类的名称（例如 `AI`、`YouTube`、`国内服务`），有节点经中转条目连接时还有 `中转节点`，Surge 另有 `Fallback`（与 `自动选择` 一起出现）；不带产品名，也没有注释。
- 公开链接的响应头只有 `Content-Type`、`Cache-Control`、`Content-Disposition`（订阅名称）、`profile-update-interval`、按需的 `Subscription-Userinfo`，以及面板给所有响应加的通用安全头（`X-Content-Type-Options`、`X-Frame-Options`、`Referrer-Policy`、`Content-Security-Policy`）。Caddy 转发时会加 `Via: 1.1 Caddy`，按上面「订阅域名」的示例配置会去掉。不发送 `profile-web-page-url` 这类指向面板的头。
- 设置了订阅域名时，链接、二维码和 Surge 托管配置的第一行都只有订阅域名。没有设置时链接使用面板自己的地址，订阅页会提示这一点。
- 订阅没有可用节点时公开端点返回 409，说明里不提面板。订阅域名上 `/sub/` 以外的路径由反向代理返回 404，`/sub/` 下没有对应链接的路径由控制器返回 404 或 401，都不返回面板页面。
- 选择「包含面板中转节点」后，中转节点的地址和名称会下发给客户端；「经中转节点」的连接方式也只在这时可选。面板在选项中注明会暴露中转节点地址。

仍然能看到的：链接路径中的令牌以 `rsub_` 开头，这只是令牌格式，不含地址或名称；订阅域名解析到面板所在服务器的 IP。

0.152.0 起主组名从 `Relay` 改为 `节点选择`，`Relay entry` 改为 `中转节点`，Surge 配置不再以 `# Relay subscription` 开头，面板新建订阅的显示名称前缀默认留空。已导入的客户端下次更新订阅后，原来在 `Relay` 组里的手动选择恢复为默认的第一项。

## 编辑订阅

`PUT /api/v1/subscriptions/{id}` 修改订阅设置，令牌不变，已导入的客户端下次拉取即得到新内容：

```json
{"name": "手机", "format": "clash", "template": {"name_prefix": "", "node_tags": ["hk"]}, "allow_sources": ["203.0.113.0/24"], "expires_in_days": 30}
```

- 请求体是完整设置：`name`、`format` 必填；省略 `template` 或 `allow_sources` 会恢复默认值（默认模板、不限来源），与创建时相同。`expires_in_days` 省略时保留当前到期时间，填写时从现在起重新计算（1..3650 天）。不接受 `token`、`user_id` 等其他字段。
- 令牌、所有者、创建时间、使用次数与最近使用时间不变；返回更新后的订阅元数据。审计动作 `subscription.update`。
- 权限与创建相同：须能管理该订阅（系统管理员、本租户普通用户订阅的租户管理员、本人），且非本人时须能为该所有者创建订阅；只读账号和 `read` 范围的 API 令牌返回 403。设置无效时返回 400 且不修改记录。
- 面板订阅列表的「编辑」使用创建表单，预填当前设置；“有效天数”留空表示保持当前到期时间。

## 复制为新订阅

订阅列表每行的「复制为新订阅」打开新建表单，按原订阅预填，用来给另一个人或另一台设备发一条设置相同的链接：

- 带过来的有：格式、面板中转节点、你能使用的节点池节点和它们的连接方式（代理链）、直接写在订阅里的节点、名称前缀、地址替换、节点标签、分流模板、UDP、来源限制和分类。名称为「原名称 副本」，备注为空；所有者为原订阅的所有者，它不在你可选的所有者中时为你自己；有效天数为原订阅剩下的天数，原订阅已到期时为 365。这些都可以改，表单底部写明保存后新建的订阅。
- 你没有权限使用的节点不带过来，表单写明少了几个；经它们连接的节点连接方式留空，保存前须重新选择，不会改为直连。原订阅的分流模板你看不到时改用默认模板，并有提示。
- 保存与「新建订阅」相同：服务器检查权限、所有者、节点和有效期，生成新的令牌、链接和二维码，审计动作 `subscription.create`。原订阅、它的链接和使用次数都不变。复制不读取、不保存原订阅的令牌，也没有专门的复制接口。

## 分类、搜索与批量归类

订阅和节点池节点可以有管理分类，例如「年付客户」「落地」，在新建、编辑、添加节点和批量导入表单的「分类」里填写，多个用逗号或 `、` 分隔。分类在列表中显示为标签，只用来在面板里整理和筛选，不进入任何订阅内容。

- **搜索**：订阅列表按名称、备注、所有者、分类，以及它下发的节点的名称、地址和端口搜索；节点池按名称、地址、端口、用户名、所有者和分类搜索。输入多个词时每个词都要出现，不区分大小写。
- **筛选**：订阅按分类（含「未分类」）、格式和到期状态，节点池按分类、类型和到期状态。到期状态分为未到期、7 天内到期、已到期和不过期。列表刷新后筛选条件保留。
- **批量归类**：勾选行后，「归类」加上分类，「移出分类」去掉选中的分类；「全选显示的 N 项」勾选当前显示的全部行。只修改勾选且正在显示的行，被筛选隐藏的勾选行不变，选择栏写明有几项被隐藏。
- **订阅表单的节点选择**：节点池超过 5 个节点时，同样可以按名称、地址、端口或分类搜索，按分类、类型、到期状态和是否勾选筛选，「勾选显示的节点」一次勾选筛选结果。筛选只隐藏行：被隐藏的已勾选节点和它们的连接方式照常保存，计数写明有几个被隐藏，不会因此去掉节点，代理链也不会改为直连。
- **手机**：订阅列表和节点池在窄屏上显示为卡片，每项的字段分两列排列，勾选框在右上角。

`POST /api/v1/subscriptions/categories` 批量修改分类：

```json
{"subscriptions": ["<订阅 id>"], "pool": ["<节点池 id>"], "add": ["年付客户"], "remove": ["待续费"]}
```

- 先去掉 `remove`，再加上 `add`；全部成功或全部不改，返回 `{"ok": true}`。`add` 和 `remove` 至少一个不为空，两个列表合计至少一项、最多 2000 项。
- 每一项都须能修改：订阅与编辑订阅相同，不能管理时返回 403，不存在时返回 404；节点池节点与修改节点相同，只读账号返回 403，不存在或看不到时返回 404。修改后超过 8 个分类返回 400。
- 审计动作 `subscription.categorize`，详情记下订阅和节点的 id 以及加上、去掉的分类。分类也可以在新建、编辑订阅和添加、修改节点池节点时直接填写，见「[API](#api)」。删除订阅或节点时一并删除它的分类。

## 来源限制

`allow_sources` 是可选的 CIDR 列表（最多 64 个，如 `203.0.113.0/24`、`2001:db8::/32`；单个地址写 `/32` 或 `/128`，面板会自动补全）。空列表不限制来源。

- 客户端地址与登录限频使用同一规则：默认只看直连地址，回环也不例外。仅在直接对端是可信代理时才取最后一个 `X-Forwarded-For` 条目，并采纳 `X-Forwarded-Proto`。代理必须覆盖来源或在最后追加真实地址，并重写协议头。
- 同机代理连接 `127.0.0.1` 时，在控制器安装配置里加 `"trusted_proxies":["127.0.0.1"]`，直接启动用 `RELAY_TRUSTED_PROXIES=127.0.0.1`。同一地址上的其他进程也会受到信任。升级时安装器可识别标准同机 Caddy 直连配置，显式 `[]` 可关闭。其他代理请填写直接对端的准确 IP，见[部署说明](DEPLOYMENT_GUIDE_EN.md)。
- 不在列表内的来源得到与未知令牌完全相同的响应（401 与相同正文），不暴露链接是否存在，也不计入使用次数。按令牌的限频照常计数，因此持有链接的其他来源仍可能占用该令牌每分钟 60 次的额度。
- 来源限制只作用于公开拉取，不影响登录后的预览。

## 轮换宽限期

`POST /api/v1/subscriptions/{id}/rotate` 可带 `{"grace_minutes": n}`（0..1440）。省略请求体或 `0` 与原来相同：旧令牌立即失效。

- `n > 0` 时，被替换的令牌在 `n` 分钟内仍可拉取，便于逐台更换客户端；新旧令牌返回同样的内容，并受同样的来源限制和有效期约束。
- 只保留被本次轮换替换的那个令牌：宽限期内再次轮换时，更早的令牌立即失效。
- 记录只保存旧令牌的 SHA-256（`previous_token_hash`）和期满时间（`previous_token_expires_at_ms`），索引 `subscription_token:<旧哈希>` 保留到期满。期满后第一次用旧令牌访问时删除该索引并清除记录中的旧哈希；删除订阅时两条索引一起删除。
- 订阅元数据返回 `previous_token_expires_at_ms`（无宽限时为 `null`）；面板在到期列显示“轮换前的旧链接有效至 …”。轮换仍会重置使用次数。

## 用量与到期头（`Subscription-Userinfo`）

公开拉取在 Relay 知道所有者的额度或套餐时返回：

```text
Subscription-Userinfo: download=5368709120; total=107374182400; expire=1798761600
```

每一项的含义：

| 项 | 来源 | 何时省略 |
| --- | --- | --- |
| `upload` | 不发送。共享额度按上下行合计计量，无法如实拆分方向；客户端把缺失项当作 0 | 总是 |
| `download` | 所有者 user 范围共享额度（含套餐权益绑定的额度）的 `consumed_bytes`：控制器已确认、去重的上下行合计接纳字节。不含尚未归还的预留（`committed_bytes - consumed_bytes`）。客户端按 `upload + download` 计算已用量，结果与额度一致 | 所有者没有 user 额度 |
| `total` | 该额度的 `limit_bytes` | 没有 user 额度；或套餐不限流量（上限为计数器最大值） |
| `expire` | 套餐权益的到期时间（`expires_at_ms`），Unix 秒，向下取整 | 没有套餐权益；或套餐因全部退款提前失效、记录的到期时间仍在未来 |

- 两者都没有时不发送此头。租户和节点额度与其他用户共享，不计入。
- 订阅链接自己的有效期不写入 `expire`：链接到期只停止更新配置，不停止节点服务。
- 数值是拉取时控制器的视图。节点按预留批次上报，客户端看到的已用量可能落后于实际。
- 登录后的预览不含此头。见 [BUDGETS.md](BUDGETS.md) 与 [COMMERCE.md](COMMERCE.md)。

## API

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/api/v1/subscriptions` | 列出可见订阅（不含令牌），每条带 `categories` |
| POST | `/api/v1/subscriptions` | `{name,format,template,expires_in_days,user_id?,allow_sources?,note?,routing?,categories?}`；`routing` 为分流模板 id，省略时跟随所有者的默认模板；`categories` 为管理分类，省略时没有；返回 `{subscription,token,url,shadowrocket_url,qr_svg}`，`clash` 格式另有 `shadowrocket_config_url` 和 `config_qr_svg`，见「导入客户端」 |
| GET | `/api/v1/subscriptions/{id}` | 读取一条订阅的元数据 |
| PUT | `/api/v1/subscriptions/{id}` | `{name,format,template?,allow_sources?,expires_in_days?,note?,routing?,categories?}`；修改设置，令牌不变；省略或空白的 `note` 清除备注，省略 `routing` 改为跟随默认模板，省略 `categories` 保留当前分类；返回订阅元数据 |
| POST | `/api/v1/subscriptions/categories` | `{subscriptions,pool,add,remove}`：给订阅和节点池节点批量去掉、加上管理分类，全部成功或全部不改；返回 `{"ok":true}`，见「分类、搜索与批量归类」 |
| GET | `/api/v1/subscriptions/{id}/preview` | 返回 `{content,content_type,entries,skipped}`，用于登录预览 |
| POST | `/api/v1/subscriptions/{id}/rotate` | 可选 `{grace_minutes}`（0..1440）；生成新令牌，旧令牌立即失效或在宽限期后失效；返回与创建相同的字段 |
| GET | `/api/v1/subscriptions/settings` | `{link_base}`：新链接使用的地址，未设置时为 `null`，见「订阅域名」 |
| PUT | `/api/v1/subscriptions/settings` | `{link_base}`；仅系统管理员；`null` 或空白清除 |
| GET | `/api/v1/subscriptions/pool` | 可见的节点池节点，按名称排序；每个节点带节点字段、`id`、`owner_id`、`created_at_ms`、`categories`，以及 `used_by`（`[{id,name,riders}]`：勾选它的可见订阅和其中经它连接的节点名）和 `other_uses`（看不到的订阅数），见「节点池」 |
| POST | `/api/v1/subscriptions/pool` | `{nodes:[…],categories?}`：加入本人的节点池，全部成功或全部不加，每个新节点都带 `categories`；返回新节点 |
| PUT | `/api/v1/subscriptions/pool/{id}` | 一个节点的完整字段，可另带 `categories` 替换它的分类（省略时保留）；修改后所有勾选它的订阅下次拉取即生效；返回该节点 |
| DELETE | `/api/v1/subscriptions/pool/{id}` | 没有订阅勾选时删除；否则 409，加 `?force=true` 时先从这些订阅中去掉它 |
| GET | `/api/v1/subscriptions/routing` | `{categories,templates,default}`：分类（`[{id,name,rules,examples,china_addresses}]`），可用的模板（内置在前；每个带 `id`、`name`、`builtin`、`owner_id`、`routing`、`used_by`（`[{id,name}]`，用它的可见订阅，含跟随默认模板的）和 `other_uses`），以及调用者的默认模板 id，见「分流模板」 |
| POST | `/api/v1/subscriptions/routing` | `{name,routing}`：加入本人的模板；`routing` 为 `{categories:{<分类 id>:<去向>},rules:[{type,value,target}]}`；返回该模板 |
| PUT | `/api/v1/subscriptions/routing/{id}` | `{name,routing}`：修改模板，用它的订阅下次拉取即生效；内置模板不能修改 |
| DELETE | `/api/v1/subscriptions/routing/{id}` | 没有订阅选择、也没有用户设为默认时删除；否则 409，加 `?force=true` 时这些订阅改为跟随默认模板，这些用户的默认恢复 `balanced` |
| PUT | `/api/v1/subscriptions/routing/default` | `{id}`：设置调用者的默认模板（内置或可见的模板）；返回 `{default}` |
| POST | `/api/v1/subscriptions/routing/preview` | `{format,routing}`：用示例订阅（SS 前置节点和经它连接的 SOCKS5 出口）生成内容，返回与订阅预览相同的字段；不保存任何东西 |
| DELETE | `/api/v1/subscriptions/{id}` | 删除记录与令牌索引（含宽限期内的旧令牌） |
| GET | `/sub/{token}` | 公开读取渲染内容；无登录、`Cache-Control: no-store`，带 `Content-Disposition`（订阅名称）和 `profile-update-interval: 24`，按需带 `Subscription-Userinfo` |
| PUT | `/api/v1/users/{id}/note` | `{note}`：账号的一行备注（最多 200 个字符），例如使用者是谁；`null` 或空白清除。权限与管理该账号相同，审计动作 `user.note`。`GET /api/v1/users` 的每个账号带 `note`，删除账号时一并删除 |

公开响应内容类型：Clash 为 `text/yaml; charset=utf-8`，其余为 `text/plain; charset=utf-8`。订阅没有兼容条目时返回 409，预览则返回 200 和完整的 `skipped` 原因。

API 令牌访问以上管理接口时，`GET` 需要 `read` 范围，其他方法（包括分流模板预览的 `POST`）需要 `users:write`。

## 限制与后续

- 真实客户端中验证了 mihomo 1.19.34 和 sing-box 1.14.4：经代理链连通，三个内置分流模板加载通过且测试网站按模板直连或经代理链，DNS 查询按「[DNS](#dns)」发往国内或经代理链发往国外（见「验证」）。DNS 设置尚未在 Clash Verge 应用、真实网络或中国大陆的网络中检查。Clash Verge 应用本身、Surge、v2rayN 尚未实测，Surge 配置按 [Surge 手册](https://manual.nssurge.com/) 书写。Shadowrocket 在用户的 iPhone 上确认了：首页扫码添加订阅和节点、在「配置」页手动导入 Clash 链接、出口节点的「代理通过」是前置 SS 节点；尚未确认：经代理链时网站看到的是出口 IP、用「相机」扫 `config_qr_svg` 一次导入配置、导入后各分类按模板分流。其余测试覆盖生成结构、YAML 解析、URI/Base64 解码、HTTP 端点、权限、轮换、限频和跳过原因。协议入口的 Surge 行和分享链接按客户端文档核对，但尚未在真实 Surge、Shadowrocket、v2rayN 中导入验证。
- 只有 Shadowsocks 入站和受管协议入口进入订阅；SOCKS5、HTTP CONNECT 和 HTTP/2 CONNECT 入站在预览中跳过。
- 模板版本化、按订阅统计流量、订阅专用限速档位、实时节点地址变更通知、公开端点持久化限频和反向代理审计尚未完成。
- 订阅记录写入 metadata，schema 保持 v5；订阅域名、账号备注、节点池、分流模板和管理分类同样写入 metadata（`subscription_link_base`、`user_note:<id>`、`subscription_pool:<id>`、`subscription_routing:<id>`、`subscription_routing_default:<用户 id>`、`subscription_category:<subscription|pool>:<id>`），旧版本忽略它们。分类放在记录之外，回退到 0.156.0 后它修改订阅或节点时分类保留，升级回来后照常显示；在 0.156.0 中删除的订阅或节点会留下一个不再被读取的分类键。0.20.0 二进制会忽略这些键，回退后订阅端点消失但数据仍在。新版本不应在未评估该回退影响时降级。
- `allow_sources`、`previous_token_hash` 和 `previous_token_expires_at_ms` 是带默认值的可选记录字段：已有订阅照常读取，不使用这些功能的记录序列化不变。回退到不认识这些字段的版本时，它们被忽略：**来源限制不再生效**，宽限期内的旧令牌立即失效。回退前先为限制来源的订阅轮换或删除链接。

## 验证

```sh
python3 scripts/check_subscriptions.py --binary target/release/relay \
  --output artifacts/subscription-check.json
```

脚本启动真实控制器和临时状态，发布一条 Shadowsocks 规则与一条普通 TCP 规则，创建五种格式的订阅并访问公开端点；用 Python `PyYAML` 独立解析 Clash、用标准库 Base64 解码 V2Ray，核对 Surge/Shadowrocket/sing-box 内容（Clash 订阅只有一个节点，主组里没有 `自动选择`）、预览跳过普通规则、轮换后旧链接 401、删除后 401。DNS 一步用不同的 User-Agent 拉取同一个 Clash 链接：Clash Verge 2.5.10、FlClash 和 Clash Meta for Android 收到的是原内容在 `GEOIP,CN` 前加一条 `GEOSITE,cn,国内服务`、末尾加上带 `nameserver-policy` 的 `dns`；Clash Verge 2.0.1 和 mihomo 收到的是在同一位置加上域名列表（5,000 条以上，含 `eastmoney.com`）、末尾加上不带 `nameserver-policy` 的 `dns`；其余部分与原内容相同，服务器和 `fake-ip-filter` 与「[DNS](#dns)」相同。Shadowrocket、浏览器、Clash Nyanpasu 和不带 User-Agent 的请求收到的内容逐字节相同、没有这两部分；Surge 和 sing-box 带各自的 DNS 设置，其他格式不随 User-Agent 变化；预览显示 Clash Verge 收到的内容。它还把一个 SS 和一个 SOCKS5 节点加入节点池，建一条勾选两者、SOCKS5 经 SS 连接的订阅，核对 Clash 内容中的 `dialer-proxy`，并确认修改节点池中的服务器后同一链接立即下发新地址。最后建一个自己的分流模板，让一条新订阅选择它，核对下发的规则（自定义规则在最前、YouTube 组的第一项是指定的节点、没有 `GEOIP`）、模板列表中的使用情况、默认模板和 Surge 预览。它不启动真实客户端，也不访问外网。结果记录在 `docs/VALIDATION.md`。

管理分类由 `cargo test -p relay-platform --test subscriptions categories_sort_links_and_pool_proxies_but_never_reach_clients` 检查：分类的整理和保留规则；五种格式的内容和订阅记录都不含分类或备注；批量归类先去掉再加上；只读账号、越过租户边界、分类过多、名称带分隔符或 id 不存在的批量请求返回错误且什么都不改；其他人只看到自己看得到的项的分类；删除订阅或节点时分类一并删除。

代理链另有一项默认忽略的端到端测试，使用真实的 mihomo 和 sing-box：

```sh
RELAY_TEST_MIHOMO=/path/to/mihomo RELAY_TEST_PROTOCOL_ENGINE=/path/to/sing-box \
  cargo test -p relay-platform --test managed_gateways -- --ignored --exact \
  subscription_clients_reach_a_socks5_exit_only_through_its_shadowsocks_front
```

测试用 Relay 的原生规则扮演用户的两台服务器：一条 Shadowsocks 规则（前置节点，出站地址 127.0.0.2）和一条带用户名密码的 SOCKS5 规则（出口，只接受 127.0.0.2 的连接）。两台服务器作为节点池节点，订阅勾选两者、不含中转条目，SOCKS5 出口经 SS 前置节点连接。真实的 mihomo 和 sing-box 分别加载生成的配置，用默认选择经代理链访问回显服务（回显服务在本机回环地址上，按规则会直连，所以 mihomo 的测试配置把全部流量交给主组）；同一出口改为直连时连接被拒绝；两条规则的流量计数证明流量先过前置节点、再过出口。去掉 `dialer-proxy` 或 `detour` 时测试失败。

分流模板另有一项默认忽略的端到端测试，同样使用真实的 mihomo 和 sing-box，并需要 Clash Verge 给 mihomo 的两个数据文件：IP 数据库（`Country.mmdb` 或 `geoip.metadb`）和 `geosite.dat`：

```sh
RELAY_TEST_MIHOMO=/path/to/mihomo RELAY_TEST_PROTOCOL_ENGINE=/path/to/sing-box \
  RELAY_TEST_MIHOMO_GEOIP=/path/to/geoip.metadb RELAY_TEST_MIHOMO_GEOSITE=/path/to/geosite.dat \
  cargo test -p relay-platform --test managed_gateways -- --ignored --exact \
  routing_templates_send_test_sites_direct_or_through_the_chain_in_real_clients
```

测试为三个内置模板分别生成三份配置（SOCKS5 出口经 SS 前置节点，前置节点按域名填写）：Clash Verge 收到的 Clash 配置（`GEOSITE,cn`，数据目录放 `geosite.dat`）、mihomo 自己拉取时收到的 Clash 配置（域名列表，数据目录没有 `geosite.dat`）和 sing-box 配置。真实客户端按域名访问 `baidu.com`、`www.qq.com`、`www.eastmoney.com`、`google.com`、`www.youtube.com`、`chatgpt.com`、`telegram.org`、不在任何列表里的 `example.org`，以及 Telegram 的一个服务器地址和本机地址。出口是一个记录请求的 SOCKS5 服务。走代理的网站必须经前置节点到达出口（来源 127.0.0.2），并且出口收到的是域名而不是 IP；直连的网站不能出现在出口。均衡规则和精简规则让两个国内网站直连，全部走代理让它们也经代理链；`www.eastmoney.com` 不在「国内服务」分类里，在两份 Clash 配置中同样直连，在 sing-box 中经代理链；其余网站在三个模板中都经代理链，本机地址都直连。

配置中的 DNS 设置保留，只把服务器换成测试的：国内的两个服务器换成本机的一个 DNS 服务器，它同时扮演运营商的 DNS（mihomo 的 `default-nameserver` 也指向它），把所有域名解析到本机的回显服务；国外的服务器换成只有出口能应答的地址（`192.0.2.53:53`），出口在 53 端口上像国外 DNS 一样应答。测试要求：走代理的网站（包括 `example.org`）从不出现在本机 DNS 中；直连的国内网站由本机 DNS 解析，从不发往国外；mihomo 为 `GEOIP,CN` 查询 `example.org` 时经前置节点发往国外（「全部走代理」不查，sing-box 不查）；Clash Verge 的 `nameserver-policy` 也换成本机的 DNS 服务器；前置节点的域名由本机 DNS 解析。去掉 `#节点选择`、去掉 `direct-nameserver`、让 `proxy-server-nameserver` 经代理，或让 sing-box 的 `default_domain_resolver` 指向国外服务器时，测试都会失败。测试不访问外网。

另外，三个内置模板和一个自建模板经预览接口生成的配置在断网环境中通过了 `mihomo -t`（数据目录中放有 IP 数据库，与 Clash Verge 相同）和 `sing-box check`；Clash 与 Surge 的规则逐条相同，sing-box 合并后的规则顺序与它们一致。带 DNS 设置后，三个内置模板的 Clash（含 `dns`）和 sing-box 配置同样在断网环境中通过了 `mihomo -t` 和 `sing-box check`；去掉 `route.default_domain_resolver` 时 sing-box 1.14.4 的检查失败。0.154.0 的三个内置模板，在只有一个和有两个直接连接节点的订阅中（都含 SOCKS5 经 SS 的代理链），Clash Verge、mihomo 和 Shadowrocket 各自收到的 Clash 配置，以及 sing-box 配置，都在断网环境中通过了 `mihomo -t`（Clash Verge 的数据目录另放 `geosite.dat`）和 `sing-box check`；`自动选择` 只出现在有两个直接连接节点的 Clash 和 Surge 配置中；Clash Verge 的配置在数据目录没有 `geosite.dat` 时检查失败，报 `can't initial GeoSite`。

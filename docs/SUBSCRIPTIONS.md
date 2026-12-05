# 客户端订阅

0.21.0 增加用户级客户端订阅：控制器把该用户在启用节点上的 Shadowsocks 入站规则渲染成常见客户端格式，并通过一个独立、可撤销的链接公开。它不把控制器会话、节点凭据或 API 令牌交给客户端；链接只包含节点地址、端口和 Shadowsocks 密钥。

订阅也可以只下发使用者自己的 Shadowsocks 和 SOCKS5 节点（面板新建订阅的默认做法，订阅里看不出面板，见「[不暴露面板](#不暴露面板)」）：节点先加入「[节点池](#节点池)」，各订阅再勾选要下发的节点，并可以让一个节点经另一个节点连接，例如 SOCKS5 出口经前置的 SS 节点（代理链），见「[你自己的节点与代理链](#你自己的节点与代理链)」。Clash 格式同时带常用分流规则，Clash Verge 和 Shadowrocket（小火箭）都能导入；链接可以使用专门的订阅域名，见「[订阅域名](#订阅域名)」和「[导入客户端](#导入客户端)」。

## 数据与安全边界

订阅记录保存在 `metadata` 的 `subscription:<id>`，公开令牌索引保存在 `subscription_token:<sha256>`，节点池中的节点保存在 `subscription_pool:<id>`。因此 schema v5、恢复日志格式和备份流程不变；记录随控制器数据库、备份和连续恢复日志一起保存。令牌使用 `rsub_` 加 32 字节随机十六进制，只保存 SHA-256 哈希，创建或轮换时返回一次明文。

- 每个用户最多 1000 个订阅，一个账号可以为它服务的每个人各建一条；名称 1..120 字节。
- 可选备注 `note`：一行，最多 200 个字符，只在面板和管理 API 中显示，不进入生成内容；空白等于没有备注。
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
| `clash` | Clash / mihomo YAML：`mode: rule`、`proxies`、`proxy-groups`、`rules` | 使用 `type: ss`、`cipher`、`password`、`udp`；主组名为 `节点选择`。Clash Verge（mihomo 内核）和 Shadowrocket 都导入这个格式，代理链用 `dialer-proxy`；规则见「[Clash 分流规则](#clash-分流规则)」。面板新建订阅默认使用此格式 |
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
- `[General]`：`loglevel = notify`、`dns-server = system`，`skip-proxy` 让本机、局域网和 `*.local` 绕过系统代理，`exclude-simple-hostnames = true`；连通性测试使用 `http://www.apple.com/library/test/success.html`（直连）和 `http://www.gstatic.com/generate_204`（代理）。
- `[Proxy Group]`：
  - `节点选择`：主选择组。先列出经其他节点连接的节点（代理链），再列出 `Auto`、`Fallback` 和客户端直接连接的条目（直连的你的节点和中转条目）；默认使用第一项，没有代理链时默认 `Auto`。
  - `Auto`（`url-test`）：自动使用客户端直接连接的条目中延迟最低的一个。`Fallback`（`fallback`）：按顺序使用其中第一个可用的。
  - `中转节点`：只在有节点经中转条目连接时出现，见「你自己的节点与代理链」。
  - `Mainland China`：中国大陆的网站和 IP 走哪里，默认 `DIRECT`（直连），可在 Surge 里切换为 `节点选择`。
- `[Rule]`（规则判定模式下生效，按顺序匹配）：`RULE-SET,SYSTEM,DIRECT`（Apple 系统服务直连）、`RULE-SET,LAN,DIRECT`（局域网直连）、`DOMAIN-SUFFIX,cn` 与 `GEOIP,CN` 交给 `Mainland China`，其余 `FINAL,节点选择,dns-failed`。`LAN` 和 `GEOIP` 规则会先在本机解析域名；解析失败时 `dns-failed` 让请求直接走 `节点选择`。
- 组名与条目名冲突时追加 `_`，`FINAL` 和 `Mainland China` 指向改名后的主组。
- 模板 `all_proxy: true` 时没有 `Mainland China` 组，`[Rule]` 只有 `SYSTEM`、`LAN` 两条直连规则和 `FINAL`。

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
- `all_proxy`（默认 `false`）：`true` 时 Clash 和 Surge 格式只让局域网直连，其余都走主组，见「Clash 分流规则」。面板中为「分流规则 → 全部走代理」。
- `pool`：从节点池勾选的节点，见「节点池」。
- `upstreams`：直接写在订阅里的节点（节点池出现前的写法），见「你自己的节点与代理链」。
- 取默认值的 `relay_entries`、`all_proxy` 和空的 `pool`、`upstreams` 不写入记录，读取时省略它们等于默认值。
- 端口段规则会展开为每个端口一个条目，`advertise` 端口按偏移递增，名称带端口后缀。超过 65535 的偏移会被跳过。

模板在创建或编辑时作为记录的一部分保存（轮换不改变模板）；节点之后改名、改标签或改地址不会重写已生成的订阅内容，只有重新渲染（客户端再次拉取）时才按当前节点配置生成。这使“模板快照”与实时节点状态有明确边界：快照保存的是显示选项，不冻结节点地址。

## 节点池

用户自己的 Shadowsocks 和 SOCKS5 节点先加入节点池，各订阅再勾选。订阅只保存节点池 id 和连接方式，不复制节点：在节点池中修改服务器、端口、密码或到期日后，所有勾选它的订阅在客户端下次拉取时都使用新设置，订阅链接不变。

- **面板**：左侧菜单「客户端订阅」下面的「节点池」，或订阅页的「节点池」按钮。「添加节点」逐个填写，也可以粘贴一条 `ss://` 或 `socks5://` 链接后点「填入」；「批量导入」每行粘贴一条链接，名称与已有节点重复时自动编号，有一行无法识别就全部不导入。表格的「用在这些订阅」一列列出勾选它的订阅，以及这些订阅中经它连接的节点。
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

## Clash 分流规则

`clash` 格式带 `mode: rule` 和一组不需要下载规则集的规则，只用 `DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、`GEOIP` 和 `MATCH`，这些类型 Shadowrocket 也能读取。按顺序匹配：

1. `DOMAIN-SUFFIX,local` 和局域网、回环、链路本地、CGNAT 地址（`IP-CIDR` 带 `no-resolve`）走 `DIRECT`。
2. ChatGPT、Claude、Gemini、Perplexity、Grok、Copilot、Poe 等 AI 服务的域名交给选择组 `AI`。`AI` 默认跟随主组 `节点选择`，也可以在客户端里单独选一个节点（例如家宽出口）。
3. `.cn` 和常见中国大陆网站（百度、腾讯、淘宝、京东、哔哩哔哩、微博、抖音、小红书等）交给选择组 `Mainland China`，然后 `GEOIP,CN` 也交给它。`Mainland China` 默认 `DIRECT`（直连），可切换为 `节点选择`。域名规则在 `GEOIP` 之前，常见网站不需要先在本机解析域名。
4. 其余 `MATCH,节点选择`。

`GEOIP` 需要客户端的 IP 数据库：mihomo 在数据目录中找不到时会在启动时下载 `geoip.metadb`。组名与条目名冲突时追加 `_`，规则指向改名后的组。

模板 `all_proxy: true`（面板「分流规则 → 全部走代理」）去掉第 2、3 步和 `AI`、`Mainland China` 两个组：只有局域网直连，其余都走 `节点选择`。Surge 格式同样只保留 `SYSTEM`、`LAN` 两条直连规则和 `FINAL`。客户端自己的出站模式（规则、全局、直连）仍然优先：Clash Verge 用应用内的模式设置代替配置中的 `mode`（[源码 `HANDLE_FIELDS`](https://github.com/clash-verge-rev/clash-verge-rev/blob/dev/src-tauri/src/enhance/field.rs)），Shadowrocket 只在「全局路由」为「配置」时使用配置文件的规则。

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

Caddy 默认传递原始 `Host` 并追加 `X-Forwarded-For`、`X-Forwarded-Proto`，所以「来源限制」和 Surge 自动更新照常工作。Caddy 与控制器必须在同一台机器上，见「来源限制」。访问日志会记录带令牌的路径，见「数据与安全边界」。

## 导入客户端

创建或轮换链接时，接口在令牌之外返回完整链接和 Shadowrocket 用的二维码，面板在链接对话框中显示：

- `url`：`<订阅域名或请求地址>/sub/<令牌>`。
- `shadowrocket_url`：`sub://` 加链接的标准 Base64，再加 `#` 和 URL 编码的订阅名称，供 Shadowrocket 首页左上角的「扫码添加」使用。Shadowrocket 按标准 Base64 解码这一段，不接受 URL 安全的 `-`、`_`（见 [3x-ui #5001](https://github.com/MHSanaei/3x-ui/issues/5001)）。用户在 iPhone 上确认扫码后添加了订阅和其中的节点。
- `qr_svg`：`shadowrocket_url` 的二维码（SVG）。

没有设置订阅域名、请求也没有可用的 `Host` 时，只返回 `subscription` 和 `token`。

- **Shadowrocket（小火箭）**：扫码后添加为订阅，导入的是节点。规则来自当前使用的配置文件；Shadowrocket 自带的 `default.conf` 已包含国内外主要网站的分流规则。要改用本订阅的规则，在「配置」页右上角 ➕ 粘贴同一个链接、下载，再点它选「使用配置」：按[社区使用手册](https://lowertop.github.io/Shadowrocket/)「配置文件」，标准 Clash 链接同时导入配置和节点。用户在 iPhone 上确认这样导入可以完成。
- **Clash Verge**：面板的「导入 Clash Verge」按钮打开 `clash://install-config?name=<名称>&url=<链接>`（[Clash Verge Rev URL Scheme](https://www.clashverge.dev/guide/url_schemes.html)）；名称放在前面，因为 Clash Verge 把 `url=` 之后的全部内容当作链接。也可以在 Clash Verge 的「订阅」页粘贴链接后点「导入」。

公开拉取的响应还带：

- `Content-Disposition: attachment; filename*=UTF-8''<订阅名称>`：Clash Verge 用它作配置名称。
- `profile-update-interval: 24`：建议客户端每 24 小时更新一次。

## 不暴露面板

面板新建的订阅默认只下发这条订阅里填写的节点，拿到链接的人看不出背后有中转面板：

- 内容只有这些节点，加上通用的分组和规则。分组名是 `节点选择`、`AI`、`Mainland China`（Surge 另有 `Auto`、`Fallback`），不带产品名，也没有注释。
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

## 来源限制

`allow_sources` 是可选的 CIDR 列表（最多 64 个，如 `203.0.113.0/24`、`2001:db8::/32`；单个地址写 `/32` 或 `/128`，面板会自动补全）。空列表不限制来源。

- 客户端地址与登录限频使用同一规则：TCP 对端是回环地址（同机反向代理）时，取最后一个 `X-Forwarded-For` 条目，即代理追加的访问者地址；更早的条目是客户端自述，不采用；来自其他主机的请求不信任该头，直接使用对端地址。IPv4 映射的 IPv6 地址按 IPv4 比较。
- 反向代理在其他主机时，控制器看到的是代理地址；此时只能按代理地址限制，或把代理部署在控制器同机。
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
| GET | `/api/v1/subscriptions` | 列出可见订阅（不含令牌） |
| POST | `/api/v1/subscriptions` | `{name,format,template,expires_in_days,user_id?,allow_sources?,note?}`；返回 `{subscription,token,url,shadowrocket_url,qr_svg}`，见「导入客户端」 |
| GET | `/api/v1/subscriptions/{id}` | 读取一条订阅的元数据 |
| PUT | `/api/v1/subscriptions/{id}` | `{name,format,template?,allow_sources?,expires_in_days?,note?}`；修改设置，令牌不变；省略或空白的 `note` 清除备注；返回订阅元数据 |
| GET | `/api/v1/subscriptions/{id}/preview` | 返回 `{content,content_type,entries,skipped}`，用于登录预览 |
| POST | `/api/v1/subscriptions/{id}/rotate` | 可选 `{grace_minutes}`（0..1440）；生成新令牌，旧令牌立即失效或在宽限期后失效；返回与创建相同的字段 |
| GET | `/api/v1/subscriptions/settings` | `{link_base}`：新链接使用的地址，未设置时为 `null`，见「订阅域名」 |
| PUT | `/api/v1/subscriptions/settings` | `{link_base}`；仅系统管理员；`null` 或空白清除 |
| GET | `/api/v1/subscriptions/pool` | 可见的节点池节点，按名称排序；每个节点带节点字段、`id`、`owner_id`、`created_at_ms`，以及 `used_by`（`[{id,name,riders}]`：勾选它的可见订阅和其中经它连接的节点名）和 `other_uses`（看不到的订阅数），见「节点池」 |
| POST | `/api/v1/subscriptions/pool` | `{nodes:[…]}`：加入本人的节点池，全部成功或全部不加；返回新节点 |
| PUT | `/api/v1/subscriptions/pool/{id}` | 一个节点的完整字段；修改后所有勾选它的订阅下次拉取即生效；返回该节点 |
| DELETE | `/api/v1/subscriptions/pool/{id}` | 没有订阅勾选时删除；否则 409，加 `?force=true` 时先从这些订阅中去掉它 |
| DELETE | `/api/v1/subscriptions/{id}` | 删除记录与令牌索引（含宽限期内的旧令牌） |
| GET | `/sub/{token}` | 公开读取渲染内容；无登录、`Cache-Control: no-store`，带 `Content-Disposition`（订阅名称）和 `profile-update-interval: 24`，按需带 `Subscription-Userinfo` |
| PUT | `/api/v1/users/{id}/note` | `{note}`：账号的一行备注（最多 200 个字符），例如使用者是谁；`null` 或空白清除。权限与管理该账号相同，审计动作 `user.note`。`GET /api/v1/users` 的每个账号带 `note`，删除账号时一并删除 |

公开响应内容类型：Clash 为 `text/yaml; charset=utf-8`，其余为 `text/plain; charset=utf-8`。订阅没有兼容条目时返回 409，预览则返回 200 和完整的 `skipped` 原因。

## 限制与后续

- 真实客户端中只验证了 mihomo 和 sing-box 经代理链连通（见「验证」），生成的 Clash 配置（规则分流和全部走代理两种）能被 mihomo 1.19.34 加载；Clash Verge 应用本身、Surge、v2rayN 尚未实测。Shadowrocket 在用户的 iPhone 上确认了：首页扫码添加订阅和节点、在「配置」页手动导入 Clash 链接、出口节点的「代理通过」是前置 SS 节点；经代理链时网站看到的是否为出口 IP 尚未确认。其余测试覆盖生成结构、YAML 解析、URI/Base64 解码、HTTP 端点、权限、轮换、限频和跳过原因。协议入口的 Surge 行和分享链接按客户端文档核对，但尚未在真实 Surge、Shadowrocket、v2rayN 中导入验证。
- 只有 Shadowsocks 入站和受管协议入口进入订阅；SOCKS5、HTTP CONNECT 和 HTTP/2 CONNECT 入站在预览中跳过。
- 模板版本化、按订阅统计流量、订阅专用限速档位、实时节点地址变更通知、公开端点持久化限频和反向代理审计尚未完成。
- 订阅记录写入 metadata，schema 保持 v5；订阅域名、账号备注和节点池同样写入 metadata（`subscription_link_base`、`user_note:<id>`、`subscription_pool:<id>`），旧版本忽略它们。0.20.0 二进制会忽略这些键，回退后订阅端点消失但数据仍在。新版本不应在未评估该回退影响时降级。
- `allow_sources`、`previous_token_hash` 和 `previous_token_expires_at_ms` 是带默认值的可选记录字段：已有订阅照常读取，不使用这些功能的记录序列化不变。回退到不认识这些字段的版本时，它们被忽略：**来源限制不再生效**，宽限期内的旧令牌立即失效。回退前先为限制来源的订阅轮换或删除链接。

## 验证

```sh
python3 scripts/check_subscriptions.py --binary target/release/relay \
  --output artifacts/subscription-check.json
```

脚本启动真实控制器和临时状态，发布一条 Shadowsocks 规则与一条普通 TCP 规则，创建四种格式的订阅并访问公开端点；用 Python `PyYAML` 独立解析 Clash、用标准库 Base64 解码 V2Ray，核对 Surge/Shadowrocket 文本、预览跳过普通规则、轮换后旧链接 401、删除后 401。它还把一个 SS 和一个 SOCKS5 节点加入节点池，建一条勾选两者、SOCKS5 经 SS 连接的订阅，核对 Clash 内容中的 `dialer-proxy`，并确认修改节点池中的服务器后同一链接立即下发新地址。它不启动真实客户端，也不访问外网。结果记录在 `docs/VALIDATION.md`。

代理链另有一项默认忽略的端到端测试，使用真实的 mihomo 和 sing-box：

```sh
RELAY_TEST_MIHOMO=/path/to/mihomo RELAY_TEST_PROTOCOL_ENGINE=/path/to/sing-box \
  cargo test -p relay-platform --test managed_gateways -- --ignored --exact \
  subscription_clients_reach_a_socks5_exit_only_through_its_shadowsocks_front
```

测试用 Relay 的原生规则扮演用户的两台服务器：一条 Shadowsocks 规则（前置节点，出站地址 127.0.0.2）和一条带用户名密码的 SOCKS5 规则（出口，只接受 127.0.0.2 的连接）。两台服务器作为节点池节点，订阅勾选两者、不含中转条目，SOCKS5 出口经 SS 前置节点连接。真实的 mihomo 和 sing-box 分别加载生成的配置，用默认选择经代理链访问回显服务（回显服务在本机回环地址上，按规则会直连，所以 mihomo 的测试配置把全部流量交给主组）；同一出口改为直连时连接被拒绝；两条规则的流量计数证明流量先过前置节点、再过出口。去掉 `dialer-proxy` 或 `detour` 时测试失败。

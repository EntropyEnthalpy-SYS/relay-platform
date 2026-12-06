//! Routing templates: which destinations clients send direct, to the main
//! group `节点选择`, to the automatic group `自动选择` or to one proxy. A
//! template is a set of categories, each with a target, plus custom rules.
//! Every format renders the same [`Plan`], so one template routes the same
//! in Clash/mihomo, Surge and sing-box.
//!
//! Rules are written inline, in rule types Shadowrocket also reads
//! (`DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR` with `no-resolve`, `GEOIP`):
//! nothing is downloaded when a client starts. Mainland China addresses use
//! the client's built-in GeoIP database where it has one (mihomo in Clash
//! Verge, Shadowrocket, Surge) and the inline list in `china_ips.txt` for
//! sing-box, which has none.
//!
//! The category names, labels and the minimal and balanced selections follow
//! miaomiaowu (https://github.com/iluobei/miaomiaowu, MIT License); its
//! rules download GEOSITE lists, so the domain lists here are our own,
//! checked against v2fly/domain-list-community (MIT License). See
//! docs/THIRD_PARTY.md.
use super::{Entry, Skipped, hostname, label};
use anyhow::{Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Destinations a template routes together. Rules follow this order, so a
/// category listed first wins where lists overlap: `gemini.google.com` is AI,
/// not Google.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Private,
    Ai,
    Youtube,
    Google,
    Telegram,
    Github,
    Microsoft,
    Apple,
    Social,
    Streaming,
    Gaming,
    China,
}
pub struct CategoryInfo {
    pub id: Category,
    /// The panel's label and, except for [`Category::Private`], the name of
    /// the group clients show for it.
    pub name: &'static str,
    /// Domains matched with their subdomains (`DOMAIN-SUFFIX`).
    pub suffixes: &'static [&'static str],
    pub keywords: &'static [&'static str],
    /// Addresses matched only when a client connects to an address, never by
    /// resolving a domain (`no-resolve`).
    pub networks: &'static [&'static str],
}
pub const CATEGORIES: [CategoryInfo; 12] = [
    CategoryInfo {
        id: Category::Private,
        name: "私有网络",
        suffixes: &["local"],
        keywords: &[],
        networks: &[
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ],
    },
    CategoryInfo {
        id: Category::Ai,
        name: "AI",
        suffixes: &[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "sora.com",
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "claudeusercontent.com",
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "notebooklm.google.com",
            "deepmind.com",
            "deepmind.google",
            "perplexity.ai",
            "x.ai",
            "grok.com",
            "copilot.microsoft.com",
            "copilot.cloud.microsoft",
            "poe.com",
            "meta.ai",
            "mistral.ai",
            "cursor.com",
            "cursor.sh",
            "huggingface.co",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Youtube,
        name: "YouTube",
        suffixes: &[
            "youtube.com",
            "youtu.be",
            "ytimg.com",
            "googlevideo.com",
            "youtube-nocookie.com",
            "youtubei.googleapis.com",
            "youtubekids.com",
            "yt.be",
            "withyoutube.com",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Google,
        name: "Google",
        suffixes: &[
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "ggpht.com",
            "gvt1.com",
            "gvt2.com",
            "gvt3.com",
            "goo.gl",
            "g.co",
            "gmail.com",
            "android.com",
            "blogger.com",
            "blogspot.com",
            "appspot.com",
            "chrome.com",
            "chromium.org",
            "withgoogle.com",
            "recaptcha.net",
            "gmodules.com",
            "doubleclick.net",
            "1e100.net",
            "firebaseio.com",
            "firebaseapp.com",
            "googlesource.com",
            "golang.org",
            "go.dev",
            "googleadservices.com",
            "googlesyndication.com",
            "google-analytics.com",
            "googletagmanager.com",
            "app-measurement.com",
        ],
        // Google's country domains, such as google.co.jp.
        keywords: &["google"],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Telegram,
        name: "Telegram",
        suffixes: &[
            "telegram.org",
            "t.me",
            "telegram.me",
            "telegra.ph",
            "telesco.pe",
            "tdesktop.com",
            "telegram.dog",
            "cdn-telegram.org",
            "telegram-cdn.org",
            "tg.dev",
            "fragment.com",
            "graph.org",
        ],
        keywords: &[],
        // The apps connect to these addresses directly:
        // https://core.telegram.org/resources/cidr.txt (fetched 2026-12-05).
        networks: &[
            "91.108.56.0/22",
            "91.108.4.0/22",
            "91.108.8.0/22",
            "91.108.16.0/22",
            "91.108.12.0/22",
            "149.154.160.0/20",
            "91.105.192.0/23",
            "91.108.20.0/22",
            "185.76.151.0/24",
            "2001:b28:f23d::/48",
            "2001:b28:f23f::/48",
            "2001:67c:4e8::/48",
            "2001:b28:f23c::/48",
            "2a0a:f280::/32",
        ],
    },
    CategoryInfo {
        id: Category::Github,
        name: "GitHub",
        suffixes: &[
            "github.com",
            "githubusercontent.com",
            "github.io",
            "githubassets.com",
            "github.dev",
            "githubapp.com",
            "github.blog",
            "githubstatus.com",
            "ghcr.io",
            "githubcopilot.com",
            "github.community",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Microsoft,
        name: "微软服务",
        suffixes: &[
            "microsoft.com",
            "microsoftonline.com",
            "microsoft365.com",
            "cloud.microsoft",
            "live.com",
            "live.net",
            "office.com",
            "office.net",
            "office365.com",
            "outlook.com",
            "onedrive.com",
            "sharepoint.com",
            "msn.com",
            "bing.com",
            "azure.com",
            "azureedge.net",
            "windows.com",
            "windows.net",
            "windowsupdate.com",
            "msft.net",
            "msedge.net",
            "skype.com",
            "visualstudio.com",
            "s-microsoft.com",
            "aka.ms",
            "sfx.ms",
            "msauth.net",
            "msftauth.net",
            "msftstatic.com",
            "microsoftstore.com",
            "xboxservices.com",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Apple,
        name: "苹果服务",
        suffixes: &[
            "apple.com",
            "icloud.com",
            "icloud-content.com",
            "mzstatic.com",
            "apple-cloudkit.com",
            "cdn-apple.com",
            "aaplimg.com",
            "apple.news",
            "itunes.com",
            "me.com",
            "apple-dns.net",
            "apple.co",
            "applemusic.com",
            "icloud.com.cn",
            "apple.com.cn",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Social,
        name: "社交媒体",
        suffixes: &[
            "twitter.com",
            "x.com",
            "twimg.com",
            "t.co",
            "facebook.com",
            "fb.com",
            "fbcdn.net",
            "fb.me",
            "facebook.net",
            "instagram.com",
            "cdninstagram.com",
            "whatsapp.com",
            "whatsapp.net",
            "wa.me",
            "threads.net",
            "threads.com",
            "messenger.com",
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
            "reddit.com",
            "redd.it",
            "redditmedia.com",
            "redditstatic.com",
            "tiktok.com",
            "tiktokcdn.com",
            "tiktokv.com",
            "tiktokcdn-us.com",
            "byteoversea.com",
            "ibytedtos.com",
            "linkedin.com",
            "licdn.com",
            "pinterest.com",
            "pinimg.com",
            "line.me",
            "line-scdn.net",
            "signal.org",
            "bsky.app",
            "tumblr.com",
            "quora.com",
            "medium.com",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Streaming,
        name: "流媒体",
        suffixes: &[
            "netflix.com",
            "netflix.net",
            "nflxext.com",
            "nflximg.com",
            "nflximg.net",
            "nflxso.net",
            "nflxvideo.net",
            "disneyplus.com",
            "disney-plus.net",
            "dssott.com",
            "bamgrid.com",
            "disneystreaming.com",
            "hbomax.com",
            "max.com",
            "hbo.com",
            "primevideo.com",
            "aiv-cdn.net",
            "amazonvideo.com",
            "hulu.com",
            "huluim.com",
            "hulustream.com",
            "spotify.com",
            "scdn.co",
            "spotifycdn.com",
            "spoti.fi",
            "twitch.tv",
            "ttvnw.net",
            "jtvnw.net",
            "twitchcdn.net",
            "paramountplus.com",
            "peacocktv.com",
            "crunchyroll.com",
            "gamer.com.tw",
            "bahamut.com.tw",
            "abema.tv",
            "abema.io",
            "dazn.com",
            "tidal.com",
            "deezer.com",
            "soundcloud.com",
            "sndcdn.com",
            "vimeo.com",
            "vimeocdn.com",
            "dailymotion.com",
            "nicovideo.jp",
            "nimg.jp",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::Gaming,
        name: "游戏平台",
        suffixes: &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "steamserver.net",
            "steam-chat.com",
            "steamusercontent.com",
            "steamgames.com",
            "valvesoftware.com",
            "epicgames.com",
            "epicgames.dev",
            "unrealengine.com",
            "playstation.com",
            "playstation.net",
            "sonyentertainmentnetwork.com",
            "xbox.com",
            "xboxlive.com",
            "nintendo.com",
            "nintendo.net",
            "nintendo.co.jp",
            "battle.net",
            "blizzard.com",
            "ea.com",
            "origin.com",
            "ubisoft.com",
            "ubi.com",
            "riotgames.com",
            "leagueoflegends.com",
            "rockstargames.com",
            "gog.com",
            "itch.io",
            "roblox.com",
            "rbxcdn.com",
        ],
        keywords: &[],
        networks: &[],
    },
    CategoryInfo {
        id: Category::China,
        name: "国内服务",
        // Large mainland sites, matched before the address rule so they need
        // no DNS lookup on the device.
        suffixes: &[
            "cn",
            "baidu.com",
            "bdstatic.com",
            "bdimg.com",
            "baidupcs.com",
            "baidubce.com",
            "bcebos.com",
            "qq.com",
            "gtimg.com",
            "tencent.com",
            "tencent-cloud.net",
            "myqcloud.com",
            "qcloud.com",
            "wechat.com",
            "weixinbridge.com",
            "servicewechat.com",
            "tenpay.com",
            "taobao.com",
            "tmall.com",
            "alipay.com",
            "alipayobjects.com",
            "alicdn.com",
            "aliyun.com",
            "alibaba.com",
            "1688.com",
            "dingtalk.com",
            "amap.com",
            "autonavi.com",
            "youku.com",
            "ykimg.com",
            "jd.com",
            "360buyimg.com",
            "jdcloud.com",
            "bilibili.com",
            "hdslb.com",
            "bilivideo.com",
            "biliapi.net",
            "biliapi.com",
            "b23.tv",
            "weibo.com",
            "weibocdn.com",
            "sina.com",
            "sinaimg.com",
            "163.com",
            "126.com",
            "126.net",
            "127.net",
            "netease.com",
            "ydstatic.com",
            "zhihu.com",
            "zhimg.com",
            "douyin.com",
            "douyinpic.com",
            "douyinvod.com",
            "douyincdn.com",
            "douyinstatic.com",
            "snssdk.com",
            "toutiao.com",
            "toutiaoimg.com",
            "pstatp.com",
            "bytedance.com",
            "byteimg.com",
            "ixigua.com",
            "xiaohongshu.com",
            "xhscdn.com",
            "meituan.com",
            "meituan.net",
            "dianping.com",
            "pinduoduo.com",
            "yangkeduo.com",
            "pddpic.com",
            "kuaishou.com",
            "gifshow.com",
            "yximgs.com",
            "iqiyi.com",
            "iqiyipic.com",
            "qiyi.com",
            "mi.com",
            "xiaomi.com",
            "xiaomi.net",
            "miui.com",
            "huawei.com",
            "hicloud.com",
            "vmall.com",
            "oppo.com",
            "vivo.com",
            "csdn.net",
            "ctrip.com",
            "qunar.com",
            "douban.com",
            "doubanio.com",
            "sohu.com",
            "sogou.com",
            "so.com",
            "360.com",
            "qhimg.com",
            "ifeng.com",
            "xinhuanet.com",
            "cctv.com",
            "cnblogs.com",
            "jianshu.com",
            "oschina.net",
            "gitee.com",
            "ele.me",
            "mgtv.com",
            "smzdm.com",
            "suning.com",
            "vip.com",
            "58.com",
            "ke.com",
            "lianjia.com",
            "hupu.com",
            "douyu.com",
            "huya.com",
            "kugou.com",
            "ximalaya.com",
            "qidian.com",
            "unionpay.com",
            "95516.com",
            "ccb.com",
            "abchina.com",
            "cmbchina.com",
            "chinamobile.com",
            "10010.com",
            "cnki.net",
            "kingsoft.com",
            "ksyun.com",
            "qiniu.com",
            "qiniucdn.com",
            "upyun.com",
            "huaweicloud.com",
            "volcengine.com",
            "volces.com",
            "feishu.net",
            "dbankcloud.com",
            "baidustatic.com",
            "shifen.com",
        ],
        keywords: &[],
        networks: &[],
    },
];
pub fn info(category: Category) -> &'static CategoryInfo {
    &CATEGORIES[category as usize]
}
/// Mainland China address ranges for formats without a GeoIP database, from
/// APNIC's delegation file; see `scripts/update_china_ips.py`.
pub fn china_networks() -> impl Iterator<Item = &'static str> {
    include_str!("china_ips.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
}
/// Mainland China domains, matched with their subdomains, for mihomo clients
/// without a bundled geosite.dat, from v2fly/domain-list-community; see
/// `scripts/update_china_domains.py`.
pub fn china_domains() -> impl Iterator<Item = &'static str> {
    include_str!("china_domains.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
}

/// Where a category or custom rule sends its traffic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Straight to the site (`DIRECT`).
    Direct,
    /// The main group, `节点选择`.
    Main,
    /// The fastest proxy the client dials itself, `自动选择`.
    Auto,
    /// One proxy of the subscription, by name. A subscription without it
    /// uses `节点选择` instead and says so in the preview.
    Proxy(String),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Match {
    /// A domain and its subdomains.
    Domain,
    /// Domains containing the text.
    Keyword,
    /// An address range, for connections to an address.
    IpCidr,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRule {
    #[serde(rename = "type")]
    pub kind: Match,
    pub value: String,
    pub target: Target,
}
pub const MAX_RULES: usize = 500;
/// What a routing template says: categories with their targets, and custom
/// rules matched before every category, in their order. Everything else goes
/// to `节点选择`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    #[serde(default)]
    pub categories: BTreeMap<Category, Target>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<CustomRule>,
}
fn proxy_name(name: &str) -> bool {
    // Rule lines are comma-separated.
    label(name, 64) && !name.contains(',')
}
impl Routing {
    /// This routing with rule values in the form clients read: domains and
    /// keywords in lowercase, a bare address as a one-address range,
    /// ranges at their network address. Fails on a value no client reads.
    pub fn normalized(mut self) -> Result<Self> {
        ensure!(
            self.rules.len() <= MAX_RULES,
            "a routing template takes at most {MAX_RULES} custom rules"
        );
        for target in self
            .categories
            .values()
            .chain(self.rules.iter().map(|rule| &rule.target))
        {
            if let Target::Proxy(name) = target {
                ensure!(
                    proxy_name(name),
                    "a proxy target is a proxy name of 1..64 bytes without commas"
                );
            }
        }
        for rule in &mut self.rules {
            let value = rule.value.trim().to_ascii_lowercase();
            rule.value = match rule.kind {
                Match::Domain => {
                    let value = value.trim_start_matches("*.").trim_start_matches('.');
                    ensure!(
                        hostname(value) && value.parse::<IpAddr>().is_err(),
                        "“{}” is not a domain",
                        rule.value
                    );
                    value.to_owned()
                }
                Match::Keyword => {
                    ensure!(
                        !value.is_empty()
                            && value.len() <= 64
                            && value
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)),
                        "a keyword is 1..64 letters, digits, dots, hyphens or underscores, not “{}”",
                        rule.value
                    );
                    value
                }
                Match::IpCidr => {
                    let network = match value.parse::<IpNet>() {
                        Ok(network) => network.trunc(),
                        Err(_) => match value.parse::<IpAddr>() {
                            Ok(address) => IpNet::from(address),
                            Err(_) => bail!("“{}” is not an IP address or range", rule.value),
                        },
                    };
                    network.to_string()
                }
            };
        }
        Ok(self)
    }
}

pub const BALANCED: &str = "balanced";
pub const MINIMAL: &str = "minimal";
pub const ALL_PROXY: &str = "all_proxy";
/// The templates every user has, by id and name; [`BALANCED`] is the
/// default until a user picks another.
pub fn builtins() -> [(&'static str, &'static str, Routing); 3] {
    let routing = |categories: &[(Category, Target)]| Routing {
        categories: categories.iter().cloned().collect(),
        rules: vec![],
    };
    use Category::*;
    use Target::*;
    [
        (
            BALANCED,
            "均衡规则（推荐）",
            routing(&[
                (Private, Direct),
                (Ai, Main),
                (Youtube, Main),
                (Google, Main),
                (Telegram, Main),
                (Github, Main),
                (China, Direct),
            ]),
        ),
        // The rules subscriptions had before templates.
        (
            MINIMAL,
            "精简规则",
            routing(&[(Private, Direct), (Ai, Main), (China, Direct)]),
        ),
        (ALL_PROXY, "全部走代理", routing(&[(Private, Direct)])),
    ]
}
pub fn builtin(id: &str) -> Option<Routing> {
    builtins()
        .into_iter()
        .find(|(builtin, _, _)| *builtin == id)
        .map(|(_, _, routing)| routing)
}

/// The most routing templates one user keeps, besides the built-ins.
pub const MAX_TEMPLATES: usize = 100;
/// A routing template a user keeps, in `subscription_routing:<id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTemplate {
    pub id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub name: String,
    pub created_at_ms: i64,
    pub routing: Routing,
}
pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        label(name, 64),
        "a routing template name is 1..64 bytes without surrounding whitespace or control characters"
    );
    Ok(())
}
/// A subscription that routes with a template.
#[derive(Clone, Debug, Serialize)]
pub struct TemplateUse {
    pub id: String,
    pub name: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct TemplateView {
    pub id: String,
    pub name: String,
    pub builtin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<String>,
    pub routing: Routing,
    /// The subscriptions the caller can see that route with this template,
    /// including those that follow their owner's default.
    pub used_by: Vec<TemplateUse>,
    /// How many other subscriptions do.
    pub other_uses: usize,
}
#[derive(Clone, Debug, Serialize)]
pub struct CategorySummary {
    pub id: Category,
    pub name: &'static str,
    /// How many domain, keyword and address rules the category writes.
    pub rules: usize,
    pub examples: Vec<&'static str>,
    /// Mainland China addresses follow the category too.
    pub china_addresses: bool,
}
pub fn categories() -> Vec<CategorySummary> {
    CATEGORIES
        .iter()
        .map(|info| CategorySummary {
            id: info.id,
            name: info.name,
            rules: info.suffixes.len() + info.keywords.len() + info.networks.len(),
            examples: info.suffixes.iter().take(4).copied().collect(),
            china_addresses: info.id == Category::China,
        })
        .collect()
}
/// What the routing page shows: the categories, the templates the caller
/// can use, and the caller's default.
#[derive(Clone, Debug, Serialize)]
pub struct Catalog {
    pub categories: Vec<CategorySummary>,
    pub templates: Vec<TemplateView>,
    pub default: String,
}
/// Two proxies, a Shadowsocks front and a SOCKS5 exit that rides it, for
/// previewing a template before any subscription uses it.
pub fn sample_template() -> super::Template {
    use super::{Upstream, UpstreamKind, Via};
    let front = Upstream {
        name: "示例 SS".into(),
        kind: UpstreamKind::Shadowsocks,
        server: "ss.example.com".into(),
        port: 8388,
        username: None,
        password: Some("example-password".into()),
        method: Some(crate::shadowsocks::Method::Aes256Gcm),
        via: Via::Direct,
        expires_at_ms: None,
    };
    let exit = Upstream {
        name: "示例 SOCKS5".into(),
        kind: UpstreamKind::Socks5,
        server: "socks.example.com".into(),
        port: 1080,
        username: None,
        password: None,
        method: None,
        via: Via::Proxy(front.name.clone()),
        expires_at_ms: None,
    };
    super::Template {
        upstreams: vec![front, exit],
        relay_entries: false,
        ..super::Template::default()
    }
}

/// What a rule or group sends traffic to, before a format names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Policy {
    Direct,
    Main,
    Auto,
    Entry(usize),
    /// A category group, by its index in [`Plan::groups`].
    Group(usize),
}
#[derive(Clone, Copy, Debug)]
pub(super) enum Matcher<'a> {
    Suffix(&'a str),
    Keyword(&'a str),
    Network(IpNet),
}
/// A template applied to one subscription's entries, ready for any format.
pub(super) struct Plan<'a> {
    /// Category groups in rule order: name, and what clients select first.
    pub groups: Vec<(&'static str, Policy)>,
    pub rules: Vec<(Matcher<'a>, Policy)>,
    /// Where mainland China addresses go, matched after every other rule:
    /// it is the only rule that may look up a domain.
    pub china: Option<Policy>,
    /// Whether clients get `自动选择`: only when they dial two or more
    /// entries themselves, as testing one picks nothing. Without it, what
    /// targets `自动选择` goes to `节点选择`.
    pub auto: bool,
    /// Proxy targets this subscription does not have.
    pub skipped: Vec<Skipped>,
}
pub(super) fn plan<'a>(routing: &'a Routing, entries: &[Entry]) -> Plan<'a> {
    // The entries `自动选择` tests: those without a front.
    let auto = entries.iter().filter(|e| e.front.is_none()).count() > 1;
    let mut skipped = vec![];
    let mut resolve = |target: &Target, id: String, name: &str| match target {
        Target::Direct => Policy::Direct,
        Target::Auto if auto => Policy::Auto,
        Target::Main | Target::Auto => Policy::Main,
        Target::Proxy(proxy) => entries
            .iter()
            .position(|e| e.upstream.as_ref().is_some_and(|u| &u.name == proxy))
            .or_else(|| entries.iter().position(|e| &e.name == proxy))
            .map(Policy::Entry)
            .unwrap_or_else(|| {
                skipped.push(Skipped {
                    rule_id: id,
                    rule_name: name.into(),
                    reason: format!(
                        "the proxy “{proxy}” is not in this subscription; 节点选择 is used instead"
                    ),
                });
                Policy::Main
            }),
    };
    let mut rules = vec![];
    for (index, rule) in routing.rules.iter().enumerate() {
        let policy = resolve(
            &rule.target,
            format!("routing:rule:{}", index + 1),
            &rule.value,
        );
        let matcher = match rule.kind {
            Match::Domain => Matcher::Suffix(&rule.value),
            Match::Keyword => Matcher::Keyword(&rule.value),
            // Stored rules are normalized; a value that is not would be
            // left out rather than sent to clients.
            Match::IpCidr => match rule.value.parse() {
                Ok(network) => Matcher::Network(network),
                Err(_) => continue,
            },
        };
        rules.push((matcher, policy));
    }
    let mut groups = vec![];
    let mut china = None;
    for (&category, target) in &routing.categories {
        let info = info(category);
        let mut policy = resolve(target, format!("routing:{}", id(category)), info.name);
        // Local addresses never need switching in the client.
        if category != Category::Private {
            groups.push((info.name, policy));
            policy = Policy::Group(groups.len() - 1);
        }
        rules.extend(info.suffixes.iter().map(|s| (Matcher::Suffix(s), policy)));
        rules.extend(info.keywords.iter().map(|k| (Matcher::Keyword(k), policy)));
        rules.extend(
            info.networks
                .iter()
                .map(|n| (Matcher::Network(n.parse().expect("valid network")), policy)),
        );
        if category == Category::China {
            china = Some(policy);
        }
    }
    Plan {
        groups,
        rules,
        china,
        auto,
        skipped,
    }
}
pub fn id(category: Category) -> String {
    serde_json::to_value(category)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}
/// The members of a category group: its target first, then the other
/// choices a client may switch to; `自动选择` only when `auto`.
pub(super) fn members(first: Policy, main: &[usize], auto: bool) -> Vec<Policy> {
    let mut list = vec![first];
    for policy in [Policy::Main, Policy::Auto, Policy::Direct]
        .into_iter()
        .filter(|&policy| auto || policy != Policy::Auto)
        .chain(main.iter().copied().map(Policy::Entry))
    {
        if !list.contains(&policy) {
            list.push(policy);
        }
    }
    list
}
/// One rule line in Clash or Surge syntax. Address rules never resolve a
/// domain. `ip6` names the IPv6 rule type: Surge has `IP-CIDR6`, while
/// mihomo and Shadowrocket read IPv6 ranges in `IP-CIDR`.
pub(super) fn line(matcher: &Matcher, policy: &str, ip6: &str) -> String {
    match matcher {
        Matcher::Suffix(value) => format!("DOMAIN-SUFFIX,{value},{policy}"),
        Matcher::Keyword(value) => format!("DOMAIN-KEYWORD,{value},{policy}"),
        Matcher::Network(IpNet::V4(network)) => format!("IP-CIDR,{network},{policy},no-resolve"),
        Matcher::Network(IpNet::V6(network)) => format!("{ip6},{network},{policy},no-resolve"),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Format, render};
    use super::*;
    use serde_json::Value;

    /// Where a destination ends up with every group at its default choice:
    /// `DIRECT`, a proxy's name, or `自动选择`, which the client resolves
    /// by testing.
    type Decision = String;

    fn suffix(domain: &str, value: &str) -> bool {
        domain == value || domain.ends_with(&format!(".{value}"))
    }
    fn china(address: IpAddr) -> bool {
        china_networks().any(|n| n.parse::<IpNet>().unwrap().contains(&address))
    }
    /// Follows select groups to their first member; `groups` maps a group
    /// name to its kind and members.
    fn settle(policy: &str, groups: &BTreeMap<String, (String, Vec<String>)>) -> Decision {
        match groups.get(policy) {
            Some((kind, members)) if kind == "select" || kind == "selector" => {
                settle(&members[0], groups)
            }
            Some(_) => "自动选择".into(),
            None => policy.into(),
        }
    }
    /// Clash and Surge rule lines, first match wins. `GEOIP` applies to
    /// addresses only here: looking up a domain is the client's business.
    fn decide_lines(lines: &[String], destination: &str) -> String {
        let address = destination.parse::<IpAddr>().ok();
        for line in lines {
            let fields: Vec<&str> = line.split(',').collect();
            let hit = match fields[0] {
                "DOMAIN-SUFFIX" => address.is_none() && suffix(destination, fields[1]),
                "DOMAIN-KEYWORD" => address.is_none() && destination.contains(fields[1]),
                "IP-CIDR" | "IP-CIDR6" => {
                    assert_eq!(fields.get(3), Some(&"no-resolve"), "{line}");
                    address.is_some_and(|a| fields[1].parse::<IpNet>().unwrap().contains(&a))
                }
                "GEOIP" => address.is_some_and(china),
                "MATCH" | "FINAL" => return fields[1].into(),
                "RULE-SET" => false,
                other => panic!("unexpected rule type {other}"),
            };
            if hit {
                return fields[2].into();
            }
        }
        panic!("no final rule");
    }
    fn clash(content: &str, destination: &str) -> Decision {
        let parsed: serde_yaml::Value = serde_yaml::from_str(content).unwrap();
        let groups = parsed["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|g| {
                let members = g["proxies"].as_sequence().unwrap();
                (
                    g["name"].as_str().unwrap().to_owned(),
                    (
                        g["type"].as_str().unwrap().to_owned(),
                        members
                            .iter()
                            .map(|m| m.as_str().unwrap().to_owned())
                            .collect(),
                    ),
                )
            })
            .collect();
        let lines: Vec<String> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect();
        settle(&decide_lines(&lines, destination), &groups)
    }
    fn surge(content: &str, destination: &str) -> Decision {
        let section = |name: &str| -> Vec<String> {
            content
                .split(&format!("[{name}]\n"))
                .nth(1)
                .unwrap()
                .split("\n[")
                .next()
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        };
        let groups = section("Proxy Group")
            .iter()
            .map(|line| {
                let (name, rest) = line.split_once(" = ").unwrap();
                let mut parts = rest.split(", ");
                let kind = parts.next().unwrap().to_owned();
                (name.to_owned(), (kind, parts.map(str::to_owned).collect()))
            })
            .collect();
        settle(&decide_lines(&section("Rule"), destination), &groups)
    }
    fn sing_box(content: &str, destination: &str) -> Decision {
        let json: Value = serde_json::from_str(content).unwrap();
        let groups = json["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o.get("outbounds").is_some())
            .map(|o| {
                let members = o["outbounds"].as_array().unwrap();
                (
                    o["tag"].as_str().unwrap().to_owned(),
                    (
                        o["type"].as_str().unwrap().to_owned(),
                        members
                            .iter()
                            .map(|m| m.as_str().unwrap().to_owned())
                            .collect(),
                    ),
                )
            })
            .collect();
        let address = destination.parse::<IpAddr>().ok();
        let values = |rule: &Value, field: &str| -> Vec<String> {
            rule.get(field)
                .and_then(Value::as_array)
                .map(|values| {
                    values
                        .iter()
                        .map(|v| v.as_str().unwrap().to_owned())
                        .collect()
                })
                .unwrap_or_default()
        };
        for rule in json["route"]["rules"].as_array().unwrap() {
            assert!(rule.get("action").is_none(), "{rule}");
            let hit = match address {
                Some(address) => values(rule, "ip_cidr")
                    .iter()
                    .any(|n| n.parse::<IpNet>().unwrap().contains(&address)),
                None => {
                    values(rule, "domain_suffix")
                        .iter()
                        .any(|v| suffix(destination, v))
                        || values(rule, "domain_keyword")
                            .iter()
                            .any(|v| destination.contains(v.as_str()))
                }
            };
            if hit {
                return settle(rule["outbound"].as_str().unwrap(), &groups);
            }
        }
        settle(json["route"]["final"].as_str().unwrap(), &groups)
    }

    #[test]
    fn a_template_routes_every_destination_alike_in_clash_surge_and_sing_box() {
        let routing = Routing {
            categories: [
                (Category::Private, Target::Direct),
                (Category::Ai, Target::Auto),
                (Category::Youtube, Target::Proxy("示例 SS".into())),
                (Category::Google, Target::Direct),
                (Category::Telegram, Target::Main),
                (Category::Gaming, Target::Proxy("不存在".into())),
                (Category::China, Target::Direct),
            ]
            .into_iter()
            .collect(),
            rules: vec![
                CustomRule {
                    kind: Match::Domain,
                    value: "music.youtube.com".into(),
                    target: Target::Direct,
                },
                CustomRule {
                    kind: Match::Keyword,
                    value: "rocket".into(),
                    target: Target::Auto,
                },
                CustomRule {
                    kind: Match::IpCidr,
                    value: "203.0.113.0/24".into(),
                    target: Target::Proxy("示例 SS".into()),
                },
            ],
        };
        // The main group defaults to the chain's exit.
        let exit = "示例 SOCKS5";
        let expected = [
            // Custom rules come first, before the categories they overlap.
            ("music.youtube.com", "DIRECT"),
            ("www.youtube.com", "示例 SS"),
            ("my.rocket.app", "自动选择"),
            ("203.0.113.9", "示例 SS"),
            // Categories in their order: Gemini is AI, not Google.
            ("gemini.google.com", "自动选择"),
            ("chatgpt.com", "自动选择"),
            ("www.google.com", "DIRECT"),
            ("google.co.jp", "DIRECT"),
            ("telegram.org", exit),
            ("91.108.4.10", exit),
            ("2001:b28:f23d::1", exit),
            // A target this subscription lacks falls back to the main group.
            ("store.steampowered.com", exit),
            ("192.168.1.1", "DIRECT"),
            ("fe80::1", "DIRECT"),
            ("printer.local", "DIRECT"),
            ("baidu.com", "DIRECT"),
            ("www.qq.com", "DIRECT"),
            ("news.sina.com.cn", "DIRECT"),
            // Mainland addresses: GEOIP where the client has a database,
            // the inline list in sing-box.
            ("114.114.114.114", "DIRECT"),
            // Suffixes match whole labels only.
            ("notbaidu.com", exit),
            ("example.com", exit),
            ("8.8.8.8", exit),
        ];
        // A second node the client dials itself gives it 自动选择.
        let mut template = sample_template();
        template.upstreams.push(super::super::Upstream {
            name: "示例 SS 2".into(),
            server: "ss2.example.com".into(),
            ..template.upstreams[0].clone()
        });
        let content = |format| render(format, &template, &routing, &[]).unwrap();
        let (clash_profile, surge_profile, sing_profile) = (
            content(Format::Clash),
            content(Format::Surge),
            content(Format::SingBox),
        );
        for (destination, want) in expected {
            let got = [
                clash(&clash_profile.content, destination),
                surge(&surge_profile.content, destination),
                sing_box(&sing_profile.content, destination),
            ];
            assert_eq!(got, [want, want, want], "{destination}");
        }
        // With one, 自动选择 would test that node alone: no format has the
        // group, and what targets it goes to 节点选择, whose default is the
        // exit. A group or rule naming a missing group fails the profile.
        let single = sample_template();
        for format in [Format::Clash, Format::Surge, Format::SingBox] {
            let content = render(format, &single, &routing, &[]).unwrap().content;
            assert!(!content.contains("自动选择"), "{format:?}: {content}");
            for destination in ["my.rocket.app", "chatgpt.com"] {
                let got = match format {
                    Format::Clash => clash(&content, destination),
                    Format::Surge => surge(&content, destination),
                    _ => sing_box(&content, destination),
                };
                assert_eq!(got, exit, "{format:?} {destination}");
            }
        }
        for rendered in [&clash_profile, &surge_profile, &sing_profile] {
            assert_eq!(rendered.skipped.len(), 1, "{:?}", rendered.skipped);
            assert_eq!(rendered.skipped[0].rule_id, "routing:gaming");
            assert!(rendered.skipped[0].reason.contains("“不存在”"));
        }
        // Share-link lists carry no rules, so nothing about them is missing.
        let links = render(Format::Shadowrocket, &template, &routing, &[]).unwrap();
        assert!(
            links
                .skipped
                .iter()
                .all(|s| !s.rule_id.starts_with("routing"))
        );
    }

    #[test]
    fn built_in_templates_send_mainland_sites_direct_and_the_rest_through_the_proxy() {
        let template = sample_template();
        for (id, _, routing) in builtins() {
            for format in [Format::Clash, Format::Surge, Format::SingBox] {
                let content = render(format, &template, &routing, &[]).unwrap().content;
                let decide = |destination| match format {
                    Format::Clash => clash(&content, destination),
                    Format::Surge => surge(&content, destination),
                    _ => sing_box(&content, destination),
                };
                let china = if id == ALL_PROXY {
                    "示例 SOCKS5"
                } else {
                    "DIRECT"
                };
                for (destination, want) in [
                    ("baidu.com", china),
                    ("qq.com", china),
                    ("google.com", "示例 SOCKS5"),
                    ("youtube.com", "示例 SOCKS5"),
                    ("chatgpt.com", "示例 SOCKS5"),
                    ("telegram.org", "示例 SOCKS5"),
                    ("192.168.0.1", "DIRECT"),
                ] {
                    assert_eq!(decide(destination), want, "{id} {format:?} {destination}");
                }
            }
        }
    }

    #[test]
    fn rule_values_are_normalized_or_refused() {
        let rule = |kind, value: &str| CustomRule {
            kind,
            value: value.into(),
            target: Target::Direct,
        };
        let routing = Routing {
            categories: BTreeMap::new(),
            rules: vec![
                rule(Match::Domain, " *.Example.COM "),
                rule(Match::Domain, ".cn"),
                rule(Match::Keyword, "Rocket"),
                rule(Match::IpCidr, "10.1.2.3/8"),
                rule(Match::IpCidr, "2001:db8::1"),
            ],
        }
        .normalized()
        .unwrap();
        let values: Vec<&str> = routing.rules.iter().map(|r| r.value.as_str()).collect();
        assert_eq!(
            values,
            [
                "example.com",
                "cn",
                "rocket",
                "10.0.0.0/8",
                "2001:db8::1/128"
            ]
        );
        for (kind, value) in [
            (Match::Domain, "1.2.3.4"),
            (Match::Domain, "a,b.com"),
            (Match::Domain, "exa mple.com"),
            (Match::Keyword, "a,b"),
            (Match::Keyword, ""),
            (Match::IpCidr, "10.0.0.0/33"),
            (Match::IpCidr, "example.com"),
        ] {
            let routing = Routing {
                categories: BTreeMap::new(),
                rules: vec![rule(kind, value)],
            };
            assert!(routing.normalized().is_err(), "{value}");
        }
        let comma = Routing {
            categories: [(Category::Ai, Target::Proxy("a,b".into()))]
                .into_iter()
                .collect(),
            rules: vec![],
        };
        assert!(comma.normalized().is_err());
        // The stored and API form.
        let stored: Routing = serde_json::from_value(serde_json::json!({
            "categories": {"china": "direct", "ai": {"proxy": "US home"}, "private": "direct"},
            "rules": [{"type": "ip_cidr", "value": "203.0.113.0/24", "target": "auto"}]
        }))
        .unwrap();
        assert_eq!(
            stored.categories.keys().copied().collect::<Vec<_>>(),
            [Category::Private, Category::Ai, Category::China],
            "categories keep rule order whatever order they come in"
        );
        assert!(
            serde_json::from_value::<Routing>(
                serde_json::json!({"categories": {"nope": "direct"}})
            )
            .is_err()
        );
    }

    #[test]
    fn category_lists_parse_and_stay_disjoint() {
        let mut seen = std::collections::HashMap::<&str, &str>::new();
        for (index, info) in CATEGORIES.iter().enumerate() {
            assert_eq!(info.id as usize, index, "CATEGORIES follows the enum order");
            for network in info.networks {
                assert_eq!(
                    network.parse::<IpNet>().unwrap().trunc().to_string(),
                    *network
                );
            }
            for domain in info.suffixes {
                assert!(hostname(domain), "{domain}");
                // A domain an earlier category catches would never reach its own.
                for (&earlier, owner) in &seen {
                    assert!(
                        !suffix(domain, earlier),
                        "{domain} is caught by {owner}'s {earlier}"
                    );
                }
            }
            for &domain in info.suffixes {
                seen.insert(domain, info.name);
            }
        }
        let china: Vec<IpNet> = china_networks().map(|n| n.parse().unwrap()).collect();
        assert!(china.len() > 5000, "{}", china.len());
        assert!(china.iter().all(|n| n.trunc() == *n));
    }
}

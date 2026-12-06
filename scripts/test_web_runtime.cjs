// Exercise missing telemetry and delayed API responses against the shipped UI.
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const source = fs.readFileSync('web/app.js', 'utf8');
function definition(name) {
  const match = new RegExp(`^(?:async )?function ${name}\\(`, 'm').exec(source);
  assert.ok(match, `${name} missing`);
  const firstLineEnd = source.indexOf('\n', match.index);
  if (source.slice(match.index, firstLineEnd).endsWith('}')) return source.slice(match.index, firstLineEnd);
  const end = source.indexOf('\n}', match.index);
  assert.ok(end > match.index, `${name} must be a top-level multiline function`);
  return source.slice(match.index, end + 2);
}
const constants = source.match(/^const SPAN_MS = .*;$/m)[0];
const telemetry = vm.runInNewContext(`${constants}\n${definition('nodeSeries')}\n${definition('currentRate')}\n({ nodeSeries, currentRate });`);
const now = 1_000_000;
const sample = (at_ms, forwarded_bytes) => ({ at_ms, forwarded_bytes, active_sessions: 7, probe_latency_us: null });
assert.ok(telemetry.nodeSeries([], now).rate.every(v => v === null), 'empty telemetry must not create a zero-rate observation');
assert.equal(telemetry.currentRate([]), null);
const first = sample(now - 20_000, 1_000), next = sample(now - 5_000, 16_000);
assert.ok(telemetry.nodeSeries([first], now).rate.every(v => v === null), 'one counter sample cannot establish throughput');
assert.equal(telemetry.currentRate([first]), null);
assert.equal(telemetry.currentRate([first, next]), 1_000, 'observed byte deltas must retain their rate');
const measured = telemetry.nodeSeries([first, next], now).rate.filter(v => v !== null);
assert.equal(measured.reduce((sum, value) => sum + value * 15, 0), 15_000, 'chart bins must preserve the measured byte delta');
assert.equal(telemetry.currentRate([first, sample(next.at_ms, first.forwarded_bytes)]), 0, 'measured zero must remain distinct from unknown');
assert.equal(telemetry.currentRate([first, sample(first.at_ms, 2_000)]), null, 'duplicate timestamps must not yield infinity');
assert.ok(telemetry.nodeSeries([first, sample(first.at_ms, 2_000)], now).rate.every(v => v === null));
assert.equal(telemetry.currentRate([first, sample(next.at_ms, 1)]), null, 'a restarted counter has no valid delta');
assert.ok(telemetry.nodeSeries([first, sample(next.at_ms, 1)], now).rate.every(v => v === null));

async function lateResponse(name, view, transition) {
  const actor = { id: 'original', role: 'system_admin' }, state = { actor, view, nodes: [], nodeFilter: {} }, pending = [];
  const forbidden = () => { throw new Error(`${name} rendered a response after ${transition}`); };
  const request = () => new Promise(resolve => pending.push(resolve));
  // History is fetched through a cache; the 24-hour range makes Overview request it too.
  const context = { state, URLSearchParams, api: request, loadFeatures: request, featureOn: () => true, monitoringHistory: request, readOverviewRange: () => '24h', $: forbidden, panel: forbidden, translate: value => value };
  vm.createContext(context);
  vm.runInContext(`${definition(name)}\nthis.run = ${name};`, context);
  const result = context.run();
  assert.ok(pending.length, `${name} never requested data`);
  if (transition === 'navigation') state.view = view === 'overview' ? 'nodes' : 'overview';
  else if (transition === 'logout') state.actor = null;
  else state.actor = { id: 'replacement', role: 'system_admin' };
  pending.forEach(resolve => resolve([]));
  await result;
}
async function expiredResponse(replaced, path = '/nodes') {
  const state = { token: 'original-session' }; let finish, logouts = 0;
  const context = { state, loggedOut: () => logouts++, fetch: (_url, options) => {
    assert.equal(options.headers.Authorization, 'Bearer original-session');
    return new Promise(resolve => { finish = resolve; });
  } };
  vm.createContext(context); vm.runInContext(`${definition('rateLimitReason')}\n${definition('speedTestReason')}\n${definition('egressProxyReason')}\n${definition('firewallReason')}\n${definition('api')}\nthis.run = api;`, context);
  const result = context.run(path);
  if (replaced) state.token = 'new-session';
  finish({ ok: false, status: 401, text: async () => '{"error":"expired"}' });
  await assert.rejects(result, /expired/);
  assert.equal(logouts, replaced || path === '/auth/login' ? 0 : 1, 'an old request must not sign out a new session');
}
// Users paste their own proxies as share links; each must fill the same fields the panel exports.
const methods = source.match(/^const shadowsocksMethods = .*;$/m)[0];
const links = vm.runInNewContext(`${methods}\n${['shadowsocksLink', 'socks5Link', 'base64Text', 'parseUpstreamLink'].map(definition).join('\n')}\n({ shadowsocksLink, socks5Link, parseUpstreamLink });`,
  { localize: value => value, translate: text => text, msg: (parts, ...values) => parts.reduce((out, part, i) => out + values[i - 1] + part), atob, btoa, TextEncoder, TextDecoder, Uint8Array });
const key = Buffer.alloc(32, 1).toString('base64');
for (const [link, expected] of [
  [links.shadowsocksLink({ method: '2022-blake3-aes-256-gcm', password: key }, '2001:db8::1', 9443, 'Tokyo #1'), { name: 'Tokyo #1', type: 'shadowsocks', server: '2001:db8::1', port: 9443, method: '2022-blake3-aes-256-gcm', password: key }],
  [links.shadowsocksLink({ method: 'aes-256-gcm', password: 'p@ss:w/rd' }, 'ss.example', 8388, 'Office'), { name: 'Office', type: 'shadowsocks', server: 'ss.example', port: 8388, method: 'aes-256-gcm', password: 'p@ss:w/rd' }],
  [`ss://${Buffer.from('chacha20-ietf-poly1305:pw@203.0.113.9:80').toString('base64')}`, { name: 'SS 203.0.113.9', type: 'shadowsocks', server: '203.0.113.9', port: 80, method: 'chacha20-ietf-poly1305', password: 'pw' }],
  [links.socks5Link({ username: 'a:b', password: 'p&w' }, 'home.example', 1080, 'Home'), { name: 'Home', type: 'socks5', server: 'home.example', port: 1080, username: 'a:b', password: 'p&w' }],
]) assert.deepEqual({ ...links.parseUpstreamLink(link) }, expected, link);
for (const link of ['http://h:1', 'socks5://h', 'socks5://h:70000', 'ss://YWVzLTI1Ni1nY206cHc@h:1/?plugin=obfs-local', `ss://${Buffer.from('rc4-md5:pw').toString('base64url')}@h:1`])
  assert.throws(() => links.parseUpstreamLink(link), undefined, link);

// The subscription form edits a link in place and rotation can keep the old link for a grace period.
async function subscriptionDialogs() {
  class Node {
    constructor(tag, text = '') { Object.assign(this, { tag, textContent: text, children: [], value: '', listeners: {}, classList: { toggle() {} }, firstChild: { nodeValue: text } }); }
    append(...items) { for (const item of items) if (item && typeof item === 'object') { item.parentElement = this; this.children.push(item); } }
    replaceChildren(...items) { this.children = []; this.append(...items); }
    addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); }
    fire(type) { for (const listener of this.listeners[type] || []) listener(); }
    setAttribute() {} remove() {} closest() { return this.parentElement || this; }
    inputs() { return this.children.flatMap(c => [...(c.name ? [c] : []), ...c.inputs()]); }
  }
  // The pool lists a front, an exit and a spare exit, in the server's name order.
  const pool = [
    { id: 'p-ss', name: 'HK SS', type: 'shadowsocks', server: 'hk.example', port: 8388, method: 'aes-256-gcm', password: 'pw', used_by: [], other_uses: 0 },
    { id: 'p-office', name: 'Office', type: 'socks5', server: 'office.example', port: 1080, used_by: [], other_uses: 0 },
    { id: 'p-socks', name: 'US home', type: 'socks5', server: '198.51.100.20', port: 1080, username: 'u', password: 'p', used_by: [], other_uses: 0 }];
  // The routing templates every form offers: built-ins first, then the user's own.
  const catalog = { default: 'balanced', categories: [
    { id: 'private', name: '私有网络', rules: 15, examples: ['local'], china_addresses: false },
    { id: 'ai', name: 'AI', rules: 40, examples: ['openai.com'], china_addresses: false },
    { id: 'china', name: '国内服务', rules: 300, examples: ['cn'], china_addresses: true }], templates: [
    { id: 'balanced', name: '均衡规则（推荐）', builtin: true, routing: { categories: { private: 'direct', ai: 'main', china: 'direct' } }, used_by: [], other_uses: 0 },
    { id: 'all_proxy', name: '全部走代理', builtin: true, routing: { categories: { private: 'direct' } }, used_by: [], other_uses: 0 },
    { id: 'mine', name: 'Mine', builtin: false, routing: { categories: { private: 'direct', ai: { proxy: 'Gone' } }, rules: [{ type: 'domain', value: 'example.com', target: { proxy: 'HK SS' } }] }, used_by: [{ id: 's1', name: 'phone' }], other_uses: 2 }] };
  const calls = []; let handler, form;
  const context = {
    state: { actor: { id: 'admin', role: 'system_admin' } }, Date, roleNames: {}, shadowsocksMethods: [['aes-256-gcm', 'aes-256-gcm']],
    translate: text => text, msg: (parts, ...values) => parts.reduce((out, part, i) => out + values[i - 1] + part),
    el: (tag, text) => new Node(tag, text), button: text => new Node('button', text),
    field(parent, name, text, value = '', type = 'text', required = true) { const label = new Node('label', text), input = new Node('input'); Object.assign(input, { name, type, required, value: String(value ?? '') }); label.append(input); parent.append(label); return input; },
    select(parent, name, text, options, value) { return context.field(parent, name, text, value ?? options[0][0], 'select'); },
    textarea(parent, name, text, value = '') { return context.field(parent, name, text, value, 'textarea', false); },
    submit(value, _label, callback) { form = value; handler = callback; }, modal() {}, notify() {}, $: () => ({ close() {} }),
    api: async (path, options) => { calls.push([path, options]); return path === '/users' ? [] : path === '/subscriptions/pool' ? pool : path === '/subscriptions/routing' ? catalog : { token: 'rsub_new', subscription: { name: 'phone', previous_token_expires_at_ms: null } }; },
    renderSubscriptions: async () => {}, showSubscriptionToken() {}, timestamp: String, subscriptionFormats: { clash: 'Clash', sing_box: 'sing-box' },
    number: (data, key) => data.get(key) === '' || data.get(key) === null ? null : Number(data.get(key)),
  };
  vm.createContext(context);
  vm.runInContext(['parseUpstreamLink', 'endOfDay', 'dayOf', 'upstreamFields', 'viaOptions', 'upstreamEditor', 'proxyAddress', 'proxyKind', 'poolPicker', 'subscriptionSources', 'routingTemplateName', 'subscriptionForm', 'rotateSubscription'].map(definition).join('\n') + '\nthis.edit = subscriptionForm; this.rotate = rotateSubscription;', context);
  const send = async (changes = {}) => { const values = new Map(form.inputs().map(i => [i.name, i.value])); for (const [k, v] of Object.entries(changes)) values.set(k, v); await handler({ get: k => values.has(k) ? values.get(k) : null }); return calls.at(-1); };
  const item = { id: 's1', name: 'phone', format: 'clash', allow_sources: ['203.0.113.0/24'], template: { name_prefix: 'Relay ', host: 'edge.example', node_tags: ['prod', 'hk'], udp: false, upstreams: [{ name: 'Home', type: 'socks5', server: 'home.example', port: 1080, username: 'a', password: 'b' }] } };
  await context.edit(item);
  let [path, options] = await send();
  assert.equal(path, '/subscriptions/s1'); assert.equal(options.method, 'PUT');
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { name: 'phone', format: 'clash', template: item.template, allow_sources: ['203.0.113.0/24'] }, 'an unchanged edit must send the stored settings and keep the expiry');
  [, options] = await send({ days: '30', allow_sources: '198.51.100.7\n2001:db8::/32, 2001:db8::9' });
  assert.equal(options.body.expires_in_days, 30);
  assert.deepEqual([...options.body.allow_sources], ['198.51.100.7/32', '2001:db8::/32', '2001:db8::9/128']);
  // A person's own nodes: the exit rides a front listed after it, both expire
  // (one mid-day, as the API may store it), and the relay rules and routing
  // rules are switched off. An unchanged edit keeps all of it.
  const midnight = new Date(2027, 0, 1).getTime(), midday = new Date(2027, 1, 3, 12, 30).getTime();
  const own = { id: 's2', name: 'Alice', note: 'iPhone · yearly', format: 'clash', allow_sources: [], template: { name_prefix: '', host: null, node_tags: [], udp: true, relay_entries: false, all_proxy: true, upstreams: [
    { name: 'US home', type: 'socks5', server: '198.51.100.20', port: 1080, username: 'u', password: 'p', via: { proxy: 'HK SS' }, expires_at_ms: midnight },
    { name: 'HK SS', type: 'shadowsocks', server: 'hk.example', port: 8388, method: 'aes-256-gcm', password: 'pw', via: 'direct', expires_at_ms: midday },
    { name: 'Office', type: 'socks5', server: 'office.example', port: 1080, via: 'direct' }] } };
  await context.edit(own);
  [, options] = await send();
  // A link from before templates that sent everything to the proxy keeps
  // doing so as 全部走代理; the server keeps the flag in step.
  const { all_proxy, ...ownTemplate } = own.template;
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { name: 'Alice', note: 'iPhone · yearly', format: 'clash', template: ownTemplate, allow_sources: [], routing: 'all_proxy' });
  // The exit follows its front through a rename; a changed date ends with that day.
  const inputs = () => new Map(form.inputs().map(i => [i.name, i]));
  inputs().get('upstream-name-2').value = 'HK SS 2';
  inputs().get('upstream-expires-1').value = '2027-03-04';
  [, options] = await send({ note: ' ', relay_entries: 'yes', routing: '' });
  const [exit, front] = options.body.template.upstreams;
  assert.deepEqual({ ...exit.via }, { proxy: 'HK SS 2' }); assert.equal(front.name, 'HK SS 2');
  assert.equal(exit.expires_at_ms, new Date(2027, 2, 5).getTime(), 'a date ends at the next local midnight');
  assert.equal(front.expires_at_ms, midday, 'an unchanged date keeps its stored time');
  assert.ok(!('note' in options.body) && !('relay_entries' in options.body.template) && !('all_proxy' in options.body.template) && !('routing' in options.body), 'defaults are left out');
  // Going through the relay nodes needs them in the subscription.
  inputs().get('upstream-via-3').value = 'relay';
  [, options] = await send({ relay_entries: 'yes' });
  assert.ok(!('via' in options.body.template.upstreams[2]), 'through the relay nodes is the stored default');
  await assert.rejects(send({ relay_entries: 'no' }), /Office/);
  inputs().get('upstream-via-3').value = 'direct';
  // A node whose front is gone is not quietly saved as direct or relayed.
  inputs().get('upstream-via-1').value = '';
  await assert.rejects(send(), /US home/);

  // Stored picks keep their order and choices, including a proxy another
  // administrator picked that this one cannot see.
  const picked = { id: 's3', name: 'Bob', format: 'clash', allow_sources: [], template: { name_prefix: '', host: null, node_tags: [], udp: true, relay_entries: false, pool: [
    { id: 'p-socks', via: { proxy: 'p-ss' } }, { id: 'hidden', via: 'direct' }, { id: 'p-ss', via: 'direct' }] } };
  await context.edit(picked);
  assert.ok(!inputs().has('upstream-name-1'));
  [, options] = await send();
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { name: 'Bob', format: 'clash', template: picked.template, allow_sources: [] });
  // A template this administrator cannot see stays picked.
  await context.edit({ ...picked, routing: 'hidden' });
  assert.equal((await send())[1].body.routing, 'hidden');
  await context.edit(picked);
  // Taking out the front leaves the exit to be chosen again, never direct.
  inputs().get('pick-p-ss').checked = false; inputs().get('pick-p-ss').fire('change');
  await assert.rejects(send(), /US home/);

  // A new link carries only the pool proxies ticked in it, under no product name.
  await context.edit();
  assert.equal(inputs().get('relay_entries').value, 'no'); assert.equal(inputs().get('prefix').value, '');
  assert.ok(!inputs().has('upstream-name-1'), 'new links do not write proxies in');
  await assert.rejects(send({ name: 'tablet' }), /至少勾选一个节点/);
  const tick = (id, on = true) => { inputs().get(`pick-${id}`).checked = on; inputs().get(`pick-${id}`).fire('change'); };
  // A SOCKS5 exit ticked before its front starts direct, then rides the first ticked Shadowsocks proxy.
  tick('p-socks');
  assert.deepEqual(JSON.parse(JSON.stringify((await send({ name: 'tablet' }))[1].body.template.pool)), [{ id: 'p-socks', via: 'direct' }]);
  tick('p-ss'); tick('p-office');
  [, options] = await send({ name: 'tablet' });
  assert.deepEqual(JSON.parse(JSON.stringify(options.body.template.pool)), [
    { id: 'p-ss', via: 'direct' }, { id: 'p-office', via: { proxy: 'p-ss' } }, { id: 'p-socks', via: { proxy: 'p-ss' } }], 'picks follow the pool order');
  assert.ok(!('upstreams' in options.body.template));
  // A way in chosen by hand stays, and a front taken out leaves its rider to be chosen again.
  inputs().get('pick-via-p-office').value = 'direct'; inputs().get('pick-via-p-office').fire('change');
  tick('p-ss', false); tick('p-ss');
  [, options] = await send({ name: 'tablet' });
  assert.deepEqual(JSON.parse(JSON.stringify(options.body.template.pool)).find(pick => pick.id === 'p-office'), { id: 'p-office', via: 'direct' });
  inputs().get('pick-via-p-socks').value = 'pick:p-office'; inputs().get('pick-via-p-socks').fire('change');
  tick('p-office', false);
  await assert.rejects(send({ name: 'tablet' }), /US home/);
  inputs().get('pick-via-p-socks').value = 'relay';
  await assert.rejects(send({ name: 'tablet' }), /面板中转节点/);
  tick('p-socks', false);
  [path, options] = await send({ name: 'tablet', relay_entries: 'yes' });
  assert.equal(path, '/subscriptions'); assert.equal(options.method, 'POST');
  assert.equal(options.body.template.name_prefix, '');
  assert.equal(options.body.expires_in_days, 365); assert.deepEqual([...options.body.allow_sources], []);
  assert.equal(options.body.format, 'clash', 'new links default to the format Clash Verge and Shadowrocket both read');
  await context.rotate(item);
  [path, options] = await send({ grace_minutes: '15' });
  assert.equal(path, '/subscriptions/s1/rotate'); assert.deepEqual({ ...options.body }, { grace_minutes: 15 });
  [, options] = await send({ grace_minutes: '' });
  assert.deepEqual({ ...options.body }, { grace_minutes: 0 });

  // The pool: an edit sends the proxy without a way in, a pasted list goes
  // in whole with names the pool has numbered, and one bad line stops it.
  let asked;
  Object.assign(context, { renderPool: async () => {}, confirmAction: async question => { asked = question; return true; } });
  vm.runInContext(['poolNodeForm', 'freeName', 'importPoolNodes', 'deletePoolNode'].map(definition).join('\n') + '\nthis.poolForm = poolNodeForm; this.importPool = importPoolNodes; this.deletePool = deletePoolNode;', context);
  context.poolForm(pool[2]);
  [path, options] = await send();
  assert.equal(path, '/subscriptions/pool/p-socks'); assert.equal(options.method, 'PUT');
  assert.deepEqual({ ...options.body }, { name: 'US home', type: 'socks5', server: '198.51.100.20', port: 1080, username: 'u', password: 'p' });
  const pasted = links.socks5Link({ username: 'a', password: 'b' }, 'hk2.example', 1080, 'HK SS');
  context.importPool(pool);
  await assert.rejects(send({ links: `${pasted}\nhttp://h:1` }), /第 2 行/);
  [path, options] = await send({ links: `${pasted}\n\n${pasted}` });
  assert.equal(path, '/subscriptions/pool'); assert.equal(options.method, 'POST');
  assert.deepEqual([...options.body.nodes.map(node => node.name)], ['HK SS 2', 'HK SS 3']);
  // A copy keeps every setting, its expiry included, under the next name the
  // pool lacks, and is only ever added as a node of its own.
  context.poolForm(undefined, { ...pool[2], expires_at_ms: midday }, [...pool, { name: 'US home 2' }]);
  [path, options] = await send();
  assert.equal(path, '/subscriptions/pool'); assert.equal(options.method, 'POST');
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { nodes: [{ name: 'US home 3', type: 'socks5', server: '198.51.100.20', port: 1080, username: 'u', password: 'p', expires_at_ms: midday }] });
  context.poolForm(undefined, pool[0], pool);
  assert.deepEqual(JSON.parse(JSON.stringify((await send())[1].body.nodes)), [{ name: 'HK SS 2', type: 'shadowsocks', server: 'hk.example', port: 8388, method: 'aes-256-gcm', password: 'pw' }]);
  // A proxy in use is deleted only after a confirmation that names its users.
  await context.deletePool({ id: 'p-ss', name: 'HK SS', used_by: [{ id: 's3', name: 'Bob', riders: ['US home'] }], other_uses: 1 });
  assert.equal(calls.at(-1)[0], '/subscriptions/pool/p-ss?force=true');
  assert.ok(asked.includes('使用：Bob、另外 1 个') && asked.includes('US home'), asked);
  await context.deletePool({ id: 'p-office', name: 'Office', used_by: [], other_uses: 0 });
  assert.equal(calls.at(-1)[0], '/subscriptions/pool/p-office');
  // In both languages a rotated link, with or without a grace period, is not
  // titled as a new subscription, and a copy names the node it comes from.
  let title;
  const { translate, msg, modal } = context;
  Object.assign(context, { modal: value => { title = value; }, location: { origin: 'https://panel.example' } });
  vm.runInContext(definition('showSubscriptionToken'), context);
  for (const [language, rotated, created, copied] of [
    ['zh-CN', '订阅链接已轮换 · phone', '订阅已创建 · phone', '复制节点 · HK SS'],
    ['en', 'Subscription link rotated · phone', 'Subscription created · phone', 'Copy node · HK SS']]) {
    const i18n = require('./web_i18n_helpers.cjs').loadI18n({ getItem: () => language, setItem() {} });
    Object.assign(context, { translate: i18n.t, msg: i18n.msg });
    for (const grace of ['0', '15']) {
      await context.rotate(item);
      await send({ grace_minutes: grace });
      assert.equal(title, rotated, `${language}, ${grace} minutes`);
    }
    context.showSubscriptionToken('phone', { url: 'https://panel.example/sub/rsub_new' });
    assert.equal(title, created);
    context.poolForm(undefined, pool[0], pool);
    assert.equal(title, copied);
  }
  Object.assign(context, { translate, msg, modal });

  // Routing templates: a copy starts from its source's rules, keeps a proxy
  // the pool no longer has, sends ticked categories only and drops blank
  // rules; an edit changes the template in place.
  const routingConstants = ['routingTargets', 'routingMatches'].map(name => source.match(new RegExp(`^const ${name} = .*;$`, 'm'))[0]).join('\n');
  Object.assign(context, { localize: value => value, renderRouting: async () => {} });
  vm.runInContext(routingConstants + '\n' + ['routingTargetName', 'routingTargetSelect', 'routingTarget', 'routingPreview', 'routingForm', 'deleteRouting'].map(definition).join('\n') + '\nthis.routingForm = routingForm; this.deleteRouting = deleteRouting;', context);
  const mine = catalog.templates[2];
  context.routingForm(catalog, pool, mine, 'copy');
  assert.equal(inputs().get('name').value, 'Mine 副本');
  assert.equal(inputs().get('category-target-ai').value, 'proxy:Gone');
  assert.equal(inputs().get('category-target-china').value, 'direct', 'mainland China starts direct');
  inputs().get('category-china').checked = true;
  inputs().get('rule-value-1').value = ' ';
  [path, options] = await send();
  assert.equal(path, '/subscriptions/routing'); assert.equal(options.method, 'POST');
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { name: 'Mine 副本', routing: { categories: { private: 'direct', ai: { proxy: 'Gone' }, china: 'direct' }, rules: [] } });
  context.routingForm(catalog, pool, mine, 'edit');
  inputs().get('category-target-private').value = 'proxy:HK SS';
  [path, options] = await send();
  assert.equal(path, '/subscriptions/routing/mine'); assert.equal(options.method, 'PUT');
  assert.deepEqual(JSON.parse(JSON.stringify(options.body)), { name: 'Mine', routing: { categories: { private: { proxy: 'HK SS' }, ai: { proxy: 'Gone' } }, rules: [{ type: 'domain', value: 'example.com', target: { proxy: 'HK SS' } }] } });
  // A new template starts from the balanced built-in under a name of its own.
  context.routingForm(catalog, pool, catalog.templates[0], 'new');
  assert.equal(inputs().get('name').value, '');
  assert.equal(inputs().get('category-ai').checked, true);
  // A template in use is deleted after a confirmation that names its users.
  await context.deleteRouting(mine);
  assert.equal(calls.at(-1)[0], '/subscriptions/routing/mine?force=true');
  assert.ok(asked.includes('使用：phone、另外 2 个'), asked);
}

(async () => {
  await subscriptionDialogs();
  const pages = [['renderOverview', 'overview'], ['renderNodes', 'nodes'], ['renderTemplates', 'templates'], ['renderSubscriptions', 'subscriptions'], ['renderPool', 'pool'], ['renderRouting', 'routing'], ['renderUsage', 'usage'], ['renderUsers', 'users'], ['renderAccount', 'account'], ['renderAudit', 'audit'], ['renderAlerts', 'alerts'], ['renderCapabilities', 'capabilities'], ['renderFeatures', 'features'], ['renderBudgets', 'budgets'], ['renderRecovery', 'recovery'], ['renderTopology', 'topology'], ['renderRules', 'rules'], ['renderHealth', 'health'], ['renderTickets', 'tickets'], ['renderCommerce', 'commerce'], ['renderAnnouncements', 'announcements'], ['renderDns', 'dns'], ['renderFirewall', 'firewall']];
  for (const [name, view] of pages) {
    for (const transition of ['navigation', 'logout', 'account change']) await lateResponse(name, view, transition);
  }
  await expiredResponse(false); await expiredResponse(true); await expiredResponse(false, '/auth/login');
  console.log(`UI runtime passed: unknown/zero telemetry, byte conservation, repeated timestamps, counter reset and ${pages.length * 3} delayed-response cases across all ${pages.length} API-backed pages`);
  console.log('Authentication runtime passed: current-session expiry, old-session expiry and failed sign-in');
  console.log('Subscription dialogs passed: in-place edit keeps settings and expiry, source lists, create defaults, rotation grace and its title in both languages, pool copies, routing template picks and the template editor');
})().catch(error => { console.error(error); process.exitCode = 1; });

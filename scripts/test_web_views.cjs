// Structural check: every sidebar view has a title and a refresh renderer.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const html = fs.readFileSync(process.argv[2] || 'web/index.html', 'utf8');
const source = fs.readFileSync(process.argv[3] || 'web/app.js', 'utf8');
const views = [...html.matchAll(/data-view="([^"]+)"/g)].map(match => match[1]);
assert.ok(views.length >= 10, 'sidebar views not found');
assert.equal(new Set(views).size, views.length, 'duplicate data-view entries');
const block = source.match(/const titles = localize\(\{([^}]*)\}\);/);
assert.ok(block, 'titles map not found');
const titles = block[1].split(',').map(entry => entry.split(':')[0].trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
for (const view of views) assert.ok(titles.includes(view), `missing title for view ${view}`);
const refresh = source.match(/await \(\{([\s\S]*?)\}\)\[state\.view\]\(\)/);
assert.ok(refresh, 'refresh view map not found');
for (const view of views) {
  const key = /^[a-zA-Z_$][\w$]*$/.test(view) ? view : `'${view}'`;
  assert.ok(refresh[1].includes(`${key}: render`), `missing renderer for view ${view}`);
}
const vm = require('node:vm');
const { loadI18n } = require('./web_i18n_helpers.cjs');
const cell = (tag, text = '') => ({ text, append(...items) { this.text += items.map(i => i.text).join(' '); } });
const context = { ...loadI18n(), state: {}, el: cell, namedCell: cell, canWrite: () => false, api: () => new Promise(() => {}) };
vm.runInNewContext(source.slice(source.indexOf('function sshHostCell('), source.indexOf('function egressCell(')), context);
const rule = { id: 'r' };
for (const present of [true, false]) {
  context.state.ruleNotices = present ? ['reserved_overflow', 'ssh_host_key_missing'].map(kind => ({ kind, rule_id: 'r' })) : [];
  assert.equal(context.ruleNameCell(rule).text.includes('256'), present);
  const missing = context.translate('缺少 SSH 主机密钥。重新发布后请让客户端核对新指纹。');
  assert.equal(context.sshHostCell({}, rule).text.includes(missing), present);
}
console.log(JSON.stringify({ views }));

export function exitProfiles(exit, device, secret) {
  const { endpoint, udp_port, awg_port, mtu, ipv6, dns } = exit.settings;
  const host = endpoint.includes(':') ? `[${endpoint}]` : endpoint;
  const address = [`${device.ipv4}/32`];
  if (ipv6) address.push(`${device.ipv6}/128`);
  const allowed = ['0.0.0.0/0', '::/0'];
  const options = { Jc: 1, Jmin: 10, Jmax: 20, S1: 8, S2: 12, H1: 101, H2: 102, H3: 103, H4: 104 };
  const profile = awg => [
    '[Interface]', ...(secret ? [`PrivateKey = ${secret}`] : []),
    `Address = ${address.join(', ')}`, `DNS = ${dns.join(', ')}`, `MTU = ${mtu}`,
    ...(awg ? Object.entries(options).map(([k, v]) => `${k} = ${v}`) : []),
    '', '[Peer]', `PublicKey = ${exit.public_key}`, `Endpoint = ${host}:${awg ? awg_port : udp_port}`,
    `AllowedIPs = ${allowed.join(', ')}`, 'PersistentKeepalive = 25', '',
  ].join('\n');
  const mihomo = awg => JSON.stringify({ proxies: [{
    name: awg ? 'AWG' : 'WireGuard', type: 'wireguard', server: endpoint, port: awg ? awg_port : udp_port,
    ip: device.ipv4, ipv6: ipv6 ? device.ipv6 : undefined, udp: true, mtu, 'private-key': secret,
    'public-key': exit.public_key, 'allowed-ips': allowed, 'persistent-keepalive': 25,
    'amnezia-wg-option': awg ? Object.fromEntries(Object.entries(options).map(([k, v]) => [k.toLowerCase(), k.startsWith('H') ? String(v) : v])) : undefined,
  }] }, null, 2);
  const sing = JSON.stringify({ endpoints: [{
    type: 'wireguard', tag: 'wg-exit', address, mtu, private_key: secret,
    peers: [{ address: endpoint, port: udp_port, public_key: exit.public_key, allowed_ips: allowed, persistent_keepalive_interval: 25 }],
  }] }, null, 2);
  const formats = [['WireGuard', 'relay.conf', profile(false)]];
  if (secret) formats.push(['mihomo', 'wireguard.yaml', mihomo(false)], ['sing-box', 'wireguard.json', sing]);
  if (awg_port) {
    formats.push(['AmneziaWG', 'relay-awg.conf', profile(true)]);
    if (secret) formats.push(['mihomo · AWG', 'awg.yaml', mihomo(true)]);
  }
  return formats;
}
// WireGuard profiles stay local. QR version 20-L, byte mode, mask 0.
// Eight Reed-Solomon blocks: 3 × 107 and 5 × 108 payload bytes, 28 parity bytes each.
function parity(block) {
  function multiply(a, b) {
    let product = 0;
    while (b) {
      if (b & 1) product ^= a;
      a = (a << 1) ^ (a & 128 ? 0x11d : 0);
      b >>= 1;
    }
    return product;
  }
  const divisor = [1];
  let root = 1;
  for (let i = 0; i < 28; i++) {
    divisor.push(0);
    for (let j = i + 1; j > 0; j--) divisor[j] ^= multiply(divisor[j - 1], root);
    root = multiply(root, 2);
  }
  const remainder = new Uint8Array(28);
  for (const byte of block) {
    const lead = remainder[0] ^ byte;
    remainder.copyWithin(0, 1);
    remainder[27] = 0;
    for (let i = 0; i < 28; i++) remainder[i] ^= multiply(divisor[i + 1], lead);
  }
  return remainder;
}

function codewords(text) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > 858) throw new RangeError('QR capacity exceeded');
  const data = new Uint8Array(861);
  data[0] = 0x40 | (bytes.length >> 12);
  data[1] = bytes.length >> 4;
  data[2] = bytes.length << 4;
  bytes.forEach((byte, i) => {
    data[i + 2] |= byte >> 4;
    data[i + 3] = byte << 4;
  });
  for (let i = bytes.length + 3; i < data.length; i++) data[i] = (i - bytes.length) % 2 ? 0xec : 0x11;
  const blocks = [], words = [];
  let offset = 0;
  for (let i = 0; i < 8; i++) {
    const size = i < 3 ? 107 : 108;
    blocks.push(data.subarray(offset, offset + size));
    offset += size;
  }
  for (const group of [blocks, blocks.map(parity)]) {
    for (let i = 0; i < group.at(-1).length; i++) {
      for (const block of group) if (i < block.length) words.push(block[i]);
    }
  }
  return words;
}

export function exitQr(text) {
  const words = codewords(text), size = 97;
  const rows = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  function square(cx, cy, radius) {
    for (let y = -radius; y <= radius; y++) for (let x = -radius; x <= radius; x++) {
      const distance = Math.max(Math.abs(x), Math.abs(y));
      if (rows[cy + y] && cx + x >= 0 && cx + x < size) {
        rows[cy + y][cx + x] = radius === 4 ? distance === 3 || distance <= 1 : distance !== 1;
      }
    }
  }
  for (let i = 0; i < size; i++) rows[6][i] = rows[i][6] = 1 - i % 2;
  for (const [cx, cy] of [[3, 3], [93, 3], [3, 93]]) square(cx, cy, 4);
  for (const y of [6, 34, 62, 90]) for (const x of [6, 34, 62, 90]) {
    if ((x === 6 && (y === 6 || y === 90)) || (x === 90 && y === 6)) continue;
    square(x, y, 2);
  }
  // BCH-encoded version 20 and format L/0, each repeated twice.
  for (let i = 0; i < 18; i++) {
    const x = 86 + i % 3, y = Math.floor(i / 3);
    rows[y][x] = rows[x][y] = (0x149a6 >> i) & 1;
  }
  for (let i = 0; i < 15; i++) {
    const bit = (0x77c4 >> i) & 1;
    if (i < 8) rows[i < 6 ? i : i + 1][8] = rows[8][96 - i] = bit;
    else rows[8][i === 8 ? 7 : 14 - i] = rows[82 + i][8] = bit;
  }
  rows[89][8] = 1;
  let bit = 0, up = true;
  for (let right = 96; right > 0; right -= 2) {
    if (right === 6) right--;
    for (let i = 0; i < size; i++) {
      const y = up ? 96 - i : i;
      for (const x of [right, right - 1]) {
        if (rows[y][x] !== -1) continue;
        rows[y][x] = ((words[bit >> 3] >> (7 - bit % 8)) & 1) ^ (1 - (x + y) % 2);
        bit++;
      }
    }
    up = !up;
  }
  return rows;
}

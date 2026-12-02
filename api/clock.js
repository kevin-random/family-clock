// Family Time Clock - server (Vercel serverless function)
// Env vars needed on Vercel: SUPABASE_URL, SUPABASE_SECRET_KEY
const crypto = require('crypto');
const SB = process.env.SUPABASE_URL || 'https://ptwioyeqvwiyqzchyrgr.supabase.co';
const SK = process.env.SUPABASE_SECRET_KEY;
const OPEN_MIN = 8 * 60;          // 8:00 AM
const CLOSE_MIN = 21 * 60 + 15;   // 9:15 PM
const AWAY_MS = 10 * 60 * 1000;   // 10 minutes off the store wifi
const LOCK_MS = 10 * 60 * 1000;   // 10 minute wait after an admin clocks someone out
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

async function db(path, opt = {}) {
  const r = await fetch(SB.replace(/\/$/, '') + '/rest/v1/' + path, Object.assign({}, opt, {
    headers: Object.assign({ apikey: SK, 'Content-Type': 'application/json', Prefer: 'return=representation' }, opt.headers || {})
  }));
  const t = await r.text();
  if (!r.ok) throw new Error(t);
  return t ? JSON.parse(t) : null;
}

// Normalize an address: IPv4 stays as is, IPv6 is reduced to its /64 network prefix
function norm(ip) {
  ip = String(ip || '').trim().toLowerCase();
  if (ip.startsWith('::ffff:') && ip.includes('.')) return ip.slice(7);
  if (!ip.includes(':')) return ip;
  if (ip.endsWith('::/64')) return ip;
  const parts = ip.split('::'), hs = parts[0] ? parts[0].split(':') : [], ts = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
  const fill = parts.length > 1 ? Math.max(8 - hs.length - ts.length, 0) : 0;
  const all = hs.concat(Array(fill).fill('0'), ts);
  return all.slice(0, 4).map(x => x.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

// ---- Lebanon time helpers (never uses the phone's clock) ----
function bp(d) {
  const o = {};
  new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Beirut', hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' })
    .formatToParts(d).forEach(x => { if (x.type !== 'literal') o[x.type] = +x.value; });
  return o;
}
function offset(d) { const p = bp(d); return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(d.getTime() / 1000) * 1000; }
function dayStart(d) { const p = bp(d); return new Date(Date.UTC(p.year, p.month - 1, p.day) - offset(d)); }
function rangeStart(r, now) {
  if (r === 'all') return new Date(0);
  if (r === 'month') { const p = bp(now); return new Date(Date.UTC(p.year, p.month - 1, 1) - offset(now)); }
  const s = dayStart(now); s.setUTCDate(s.getUTCDate() - (parseInt(r, 10) - 1)); return s;
}

// Lebanon wall-clock date + time -> real UTC moment
function beirutToUtc(d, t) {
  const [y, m, dd] = d.split('-').map(Number), [h, mi] = t.split(':').map(Number);
  const naive = Date.UTC(y, m - 1, dd, h, mi);
  let g = naive - offset(new Date(naive));
  g = naive - offset(new Date(g));
  return new Date(g);
}

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const fail = (m, c = 400) => res.status(c).json({ error: m, now: Date.now() });
  const out = o => res.status(200).json(Object.assign({ now: Date.now() }, o));
  try {
    if (req.method !== 'POST') return fail('POST only', 405);
    if (!SB || !SK) return fail('Server is missing SUPABASE_URL or SUPABASE_SECRET_KEY on Vercel.', 500);
    const b = req.body || {}, a = b.action, now = new Date();
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.headers['x-real-ip'] || '';

    await db('rpc/tc_closeout', { method: 'POST', body: '{}' });

    // ---- LOGIN ----
    if (a === 'login') {
      const un = String(b.username || '').trim().toLowerCase();
      const rows = await db('tc_users?username=eq.' + encodeURIComponent(un) + '&password_hash=eq.' + sha(String(b.password || '')) + '&is_active=eq.true&select=id');
      if (!rows.length) return fail('Wrong username or password.', 401);
      const token = crypto.randomBytes(24).toString('hex');
      await db('tc_sessions', { method: 'POST', body: JSON.stringify({ token, user_id: rows[0].id }) });
      return out({ token });
    }

    // ---- AUTH ----
    const ses = await db('tc_sessions?token=eq.' + encodeURIComponent(String(b.token || '')) + '&select=tc_users(*)');
    const u = ses[0] && ses[0].tc_users;
    if (!u || !u.is_active) return fail('Please log in again.', 401);
    const admin = !!u.is_admin;
    const needAdmin = () => { if (!admin) throw new Error('Admins only.'); };

    // Allowed store addresses = manual list + beacon list (auto-updated by the store device)
    const st = await db('tc_settings?key=in.(allowed_ips,beacon_ips)&select=key,value');
    const getList = k => (((st.find(x => x.key === k) || {}).value) || '').split(',').map(x => x.trim()).filter(Boolean);
    const manual = getList('allowed_ips'), beacon = getList('beacon_ips'), allowed = manual.concat(beacon);
    const setKey = (k, v) => db('tc_settings?on_conflict=key', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify({ key: k, value: v }) });
    const myN = norm(ip);
    const onNet = !!ip && allowed.some(x => x.endsWith('.') ? ip.startsWith(x) : norm(x) === myN);
    const p = bp(now), mins = p.hour * 60 + p.minute;
    const inWindow = mins >= OPEN_MIN && mins < CLOSE_MIN;
    const needNet = () => { if (!onNet) throw new Error('You must be on the store wifi to do this.'); };
    const openShift = async uid => (await db('tc_shifts?user_id=eq.' + uid + '&punch_out=is.null&select=*'))[0] || null;
    const clean = x => { const c = Object.assign({}, x); delete c.password_hash; return c; };

    if (a === 'me') {
      // Heartbeat: tracks the store wifi. Off the wifi 10+ min = shift stops at the last time seen on it.
      let open = await openShift(u.id), cut = false;
      const patch = async o => (await db('tc_shifts?id=eq.' + open.id, { method: 'PATCH', body: JSON.stringify(o) }))[0];
      if (open) {
        if (open.away_since && now - new Date(open.away_since) >= AWAY_MS) {
          await patch({ punch_out: open.last_net || open.punch_in, auto_closed: true, close_reason: 'left store wifi' });
          open = null; cut = true;
        } else if (onNet) {
          if (open.away_since || !open.last_net || now - new Date(open.last_net) > 20000) open = await patch({ last_net: now.toISOString(), away_since: null });
        } else if (!open.away_since) open = await patch({ away_since: now.toISOString() });
      }
      const today = await db('tc_shifts?user_id=eq.' + u.id + '&punch_in=gte.' + dayStart(now).toISOString() + '&order=punch_in');
      return out({ user: clean(u), open, today, onNet, inWindow, ip, cut, locked: u.locked_until && new Date(u.locked_until) > now ? u.locked_until : null });
    }
    if (a === 'punchIn') {
      needNet();
      if (!inWindow) return fail("You can't punch in at these hours. Punching in is allowed 8:00 AM to 9:15 PM (Lebanon time).");
      if (u.locked_until && new Date(u.locked_until) > now) return fail('An admin clocked you out. You can punch in again at ' + new Date(u.locked_until).toLocaleTimeString('en-US', { timeZone: 'Asia/Beirut', hour: 'numeric', minute: '2-digit' }) + '.');
      if (await openShift(u.id)) return fail('You are already punched in.');
      const fresh = (await db('tc_users?id=eq.' + u.id + '&select=hourly_rate'))[0];
      await db('tc_shifts', { method: 'POST', body: JSON.stringify({ user_id: u.id, punch_in: now.toISOString(), last_confirm: now.toISOString(), last_net: now.toISOString(), rate: fresh.hourly_rate }) });
      return out({ ok: true });
    }
    if (a === 'punchOut') {
      needNet(); const o = await openShift(u.id); if (!o) return fail('You are not punched in.');
      await db('tc_shifts?id=eq.' + o.id, { method: 'PATCH', body: JSON.stringify({ punch_out: now.toISOString() }) });
      return out({ ok: true });
    }
    if (a === 'still') {
      needNet(); const o = await openShift(u.id); if (!o) return fail('You are not punched in.');
      await db('tc_shifts?id=eq.' + o.id, { method: 'PATCH', body: JSON.stringify({ last_confirm: now.toISOString(), last_net: now.toISOString(), away_since: null }) });
      return out({ ok: true });
    }
    if (a === 'report') {
      let q = 'tc_shifts?punch_in=gte.' + rangeStart(String(b.range || '7'), now).toISOString() + '&order=punch_in.desc&select=*,tc_users(display_name)';
      if (!admin) q += '&user_id=eq.' + u.id;
      else if (b.userId && b.userId !== 'all') q += '&user_id=eq.' + parseInt(b.userId, 10);
      return out({ shifts: await db(q) });
    }
    if (a === 'setPassword') {
      const target = admin && b.userId ? parseInt(b.userId, 10) : u.id;
      if (String(b.password || '').length < 4) return fail('Password must be at least 4 characters.');
      await db('tc_users?id=eq.' + target, { method: 'PATCH', body: JSON.stringify({ password_hash: sha(String(b.password)) }) });
      return out({ ok: true });
    }

    // ---- ADMIN ONLY ----
    needAdmin();
    if (a === 'team') {
      const users = (await db('tc_users?select=*&order=id')).map(clean);
      const shifts = await db('tc_shifts?punch_in=gte.' + dayStart(now).toISOString() + '&select=*');
      return out({ users, shifts, allowed, manual, beacon, ip });
    }
    if (a === 'beacon') {
      // The store device calls this every minute; the newest address is remembered automatically.
      if (!ip) return fail('Could not read your network address.');
      if (beacon[0] !== myN) await setKey('beacon_ips', [myN].concat(beacon.filter(x => x !== myN)).slice(0, 4).join(','));
      return out({ ok: true, ip: myN });
    }
    if (a === 'createUser') {
      const un = String(b.username || '').trim().toLowerCase();
      if (!/^[a-z0-9_]{2,20}$/.test(un)) return fail('Username: 2-20 letters/numbers.');
      if (String(b.password || '').length < 4) return fail('Password must be at least 4 characters.');
      await db('tc_users', { method: 'POST', body: JSON.stringify({ username: un, display_name: String(b.displayName || un).trim(), password_hash: sha(String(b.password)), hourly_rate: parseFloat(b.rate) || 0, is_admin: !!b.isAdmin }) });
      return out({ ok: true });
    }
    if (a === 'setRate') {
      const r = parseFloat(b.rate); if (isNaN(r) || r < 0) return fail('Invalid rate.');
      await db('tc_users?id=eq.' + parseInt(b.userId, 10), { method: 'PATCH', body: JSON.stringify({ hourly_rate: r }) });
      return out({ ok: true });
    }
    if (a === 'setActive') {
      if (parseInt(b.userId, 10) === u.id) return fail("You can't deactivate yourself.");
      await db('tc_users?id=eq.' + parseInt(b.userId, 10), { method: 'PATCH', body: JSON.stringify({ is_active: !!b.active }) });
      return out({ ok: true });
    }
    if (a === 'clockOut') {
      const uid = parseInt(b.userId, 10);
      await db('tc_shifts?user_id=eq.' + uid + '&punch_out=is.null', { method: 'PATCH', body: JSON.stringify({ punch_out: now.toISOString() }) });
      await db('tc_users?id=eq.' + uid, { method: 'PATCH', body: JSON.stringify({ locked_until: new Date(now.getTime() + LOCK_MS).toISOString() }) });
      return out({ ok: true });
    }
    if (a === 'punchInFor') {
      const uid = parseInt(b.userId, 10);
      const tu = (await db('tc_users?id=eq.' + uid + '&is_active=eq.true&select=hourly_rate'))[0];
      if (!tu) return fail('User not found or disabled.');
      if (!inWindow) return fail('Punch-in is only open 8:00 AM to 9:15 PM (Lebanon time).');
      if (await openShift(uid)) return fail('They are already punched in.');
      await db('tc_shifts', { method: 'POST', body: JSON.stringify({ user_id: uid, punch_in: now.toISOString(), last_confirm: now.toISOString(), last_net: now.toISOString(), rate: tu.hourly_rate }) });
      await db('tc_users?id=eq.' + uid, { method: 'PATCH', body: JSON.stringify({ locked_until: null }) });
      return out({ ok: true });
    }
    if (a === 'addShift') {
      const uid = parseInt(b.userId, 10), re = /^\d{2}:\d{2}$/;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(b.date || '') || !re.test(b.from || '') || !re.test(b.to || '')) return fail('Pick a date and both times.');
      const sIn = beirutToUtc(b.date, b.from), sOut = beirutToUtc(b.date, b.to);
      if (isNaN(sIn) || isNaN(sOut) || sOut <= sIn) return fail('"To" must be later than "From".');
      if (sOut - sIn > 16 * 3600000) return fail("A shift can't be longer than 16 hours.");
      if (sOut > now) return fail("You can't add hours in the future.");
      const usr = (await db('tc_users?id=eq.' + uid + '&select=hourly_rate'))[0];
      if (!usr) return fail('User not found.');
      await db('tc_shifts', { method: 'POST', body: JSON.stringify({ user_id: uid, punch_in: sIn.toISOString(), punch_out: sOut.toISOString(), last_confirm: sOut.toISOString(), last_net: sOut.toISOString(), rate: usr.hourly_rate, manual: true }) });
      return out({ ok: true });
    }
    if (a === 'deleteShift') {
      await db('tc_shifts?id=eq.' + parseInt(b.shiftId, 10), { method: 'DELETE' });
      return out({ ok: true });
    }
    if (a === 'addNetwork') {
      if (!ip) return fail('Could not read your network address.');
      const list = b.reset ? [myN] : Array.from(new Set(manual.concat(myN)));
      await setKey('allowed_ips', list.join(','));
      if (b.reset) await setKey('beacon_ips', '');
      return out({ ok: true });
    }
    if (a === 'allowRange') {
      const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(ip);
      if (!m) return fail('Range is only available for IPv4 addresses. Your current address is ' + (ip || 'unknown') + '.');
      await setKey('allowed_ips', Array.from(new Set(manual.concat(m[1] + '.'))).join(','));
      return out({ ok: true });
    }
    return fail('Unknown action.');
  } catch (e) { return fail(e.message || 'Server error', 400); }
};
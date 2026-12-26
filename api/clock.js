// Family Time Clock - server (Vercel serverless function)
// Env vars on Vercel: SUPABASE_SECRET_KEY, VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, CRON_SECRET
const crypto = require('crypto');
const { db, SB, SK } = require('./_db');
const push = require('./_push');
const OPEN_MIN = 8 * 60;          // 8:00 AM
const CLOSE_MIN = 21 * 60 + 15;   // 9:15 PM
const AWAY_MS = 10 * 60 * 1000;   // 10 minutes off the store wifi
const LOCK_MS = 10 * 60 * 1000;   // 10 minute wait after an admin clocks someone out
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const r2 = x => Math.round((parseFloat(x) || 0) * 100) / 100;
const isDup = e => /23505|duplicate key/i.test(String(e && e.message));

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
function beirutToUtc(d, t) {
  const [y, m, dd] = d.split('-').map(Number), [h, mi] = t.split(':').map(Number);
  const naive = Date.UTC(y, m - 1, dd, h, mi);
  let g = naive - offset(new Date(naive));
  g = naive - offset(new Date(g));
  return new Date(g);
}
const fmt = d => new Date(d).toLocaleString('en-US', { timeZone: 'Asia/Beirut', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
const fmtT = d => new Date(d).toLocaleTimeString('en-US', { timeZone: 'Asia/Beirut', hour: 'numeric', minute: '2-digit' });
const enc = d => encodeURIComponent(d.toISOString());

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const fail = (m, c = 400) => res.status(c).json({ error: m, now: Date.now() });
  const out = o => res.status(200).json(Object.assign({ now: Date.now() }, o));
  try {
    if (req.method !== 'POST') return fail('POST only', 405);
    if (!SK) return fail('Server key missing.', 500);
    const b = req.body || {}, a = b.action, now = new Date();
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.headers['x-real-ip'] || '';

    // ---- LOGIN ----
    if (a === 'login') {
      const un = String(b.username || '').trim().toLowerCase();
      const rows = await db('tc_users?username=eq.' + encodeURIComponent(un) + '&password_hash=eq.' + sha(String(b.password || '')) + '&is_active=eq.true&select=id');
      if (!rows.length) return fail('Wrong username or password.', 401);
      const token = crypto.randomBytes(24).toString('hex');
      await db('tc_sessions', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ token, user_id: rows[0].id }) });
      return out({ token });
    }

    // One round trip for everything we need up front (this is what makes it fast)
    const [, ses, st] = await Promise.all([
      db('rpc/tc_closeout', { method: 'POST', body: '{}' }),
      db('tc_sessions?token=eq.' + encodeURIComponent(String(b.token || '')) + '&select=tc_users(*)'),
      db('tc_settings?key=in.(allowed_ips,beacon_ips)&select=key,value')
    ]);
    const u = ses[0] && ses[0].tc_users;
    if (!u || !u.is_active) return fail('Please log in again.', 401);
    const admin = !!u.is_admin;
    const needAdmin = () => { if (!admin) throw new Error('Admins only.'); };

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

    // Current state of the logged-in user. hb = heartbeat (tracks the store wifi).
    const state = async hb => {
      const today = await db('tc_shifts?user_id=eq.' + u.id + '&punch_in=gte.' + dayStart(now).toISOString() + '&order=punch_in');
      let open = today.find(s => !s.punch_out) || null, cut = false;
      if (hb && open) {
        const patch = async o => (await db('tc_shifts?id=eq.' + open.id, { method: 'PATCH', body: JSON.stringify(o) }))[0];
        let nr = null;
        if (open.away_since && now - new Date(open.away_since) >= AWAY_MS) {
          nr = await patch({ punch_out: open.last_net || open.punch_in, auto_closed: true, close_reason: 'left store wifi' }); cut = true;
        } else if (onNet) {
          if (open.away_since || !open.last_net || now - new Date(open.last_net) > 20000) nr = await patch({ last_net: now.toISOString(), away_since: null });
        } else if (!open.away_since) nr = await patch({ away_since: now.toISOString() });
        if (nr) { today[today.indexOf(open)] = nr; open = nr.punch_out ? null : nr; }
      }
      return { user: clean(u), open, today, onNet, inWindow, ip, cut, locked: u.locked_until && new Date(u.locked_until) > now ? u.locked_until : null };
    };

    if (a === 'me') return out(await state(true));

    if (a === 'punchIn') {
      needNet();
      if (!inWindow) return fail("You can't punch in at these hours. Punching in is allowed 8:00 AM to 9:15 PM (Lebanon time).");
      if (u.locked_until && new Date(u.locked_until) > now) return fail('An admin clocked you out. You can punch in again at ' + fmtT(u.locked_until) + '.');
      try {
        await db('tc_shifts', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ user_id: u.id, punch_in: now.toISOString(), last_confirm: now.toISOString(), last_net: now.toISOString(), rate: u.hourly_rate }) });
      } catch (e) { if (!isDup(e)) throw e; } // already counting: a second click never starts a second timer
      return out(Object.assign({ ok: true }, await state(false)));
    }
    if (a === 'punchOut') {
      needNet();
      await db('tc_shifts?user_id=eq.' + u.id + '&punch_out=is.null', { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ punch_out: now.toISOString() }) });
      return out(Object.assign({ ok: true }, await state(false)));
    }
    if (a === 'still') {
      needNet();
      const r = await db('tc_shifts?user_id=eq.' + u.id + '&punch_out=is.null', { method: 'PATCH', body: JSON.stringify({ last_confirm: now.toISOString(), last_net: now.toISOString(), away_since: null }) });
      if (!r.length) return fail('You are not punched in.');
      return out(Object.assign({ ok: true }, await state(false)));
    }
    if (a === 'report') {
      const re = /^\d{4}-\d{2}-\d{2}$/, dated = re.test(b.from || '') && re.test(b.to || '');
      const from = dated ? beirutToUtc(b.from, '00:00') : rangeStart(String(b.range || '7'), now);
      const to = dated ? new Date(beirutToUtc(b.to, '00:00').getTime() + 86400000) : new Date(now.getTime() + 86400000);
      // Staff only ever see their own; admins can pick one person or everyone
      const who = !admin ? u.id : (b.userId && b.userId !== 'all' ? parseInt(b.userId, 10) : null);
      const mine = who ? '&user_id=eq.' + who : '';
      const [shifts, pays, rows] = await Promise.all([
        db('tc_shifts?punch_in=gte.' + enc(from) + '&punch_in=lt.' + enc(to) + mine + '&order=punch_in.desc&select=*,tc_users(display_name)'),
        db('tc_payments?paid_at=gte.' + enc(from) + '&paid_at=lt.' + enc(to) + mine + '&order=paid_at.desc&limit=200&select=user_id,amount,note,paid_at'),
        db('rpc/tc_payroll', { method: 'POST', body: JSON.stringify({ p_from: new Date(0).toISOString(), p_to: now.toISOString() }) })
      ]);
      const sel = rows.filter(r => !who || r.user_id === who);
      const sum = k => r2(sel.reduce((s, r) => s + (parseFloat(r[k]) || 0), 0));
      const earned = sum('earned_all'), paid = sum('paid_all');
      const payments = pays.map(p => Object.assign(p, { name: (rows.find(r => r.user_id === p.user_id) || {}).name || '' }));
      return out({ shifts, payments, balance: { earned, paid, owed: r2(earned - paid) } });
    }
    if (a === 'setPassword') {
      const target = admin && b.userId ? parseInt(b.userId, 10) : u.id;
      if (String(b.password || '').length < 4) return fail('Password must be at least 4 characters.');
      await db('tc_users?id=eq.' + target, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ password_hash: sha(String(b.password)) }) });
      return out({ ok: true });
    }
    if (a === 'subscribe') {
      const s = b.sub || {};
      if (!s.endpoint || !s.keys || !s.keys.p256dh || !s.keys.auth) return fail('Bad notification subscription.');
      await db('tc_push?on_conflict=endpoint', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify({ user_id: u.id, endpoint: s.endpoint, p256dh: s.keys.p256dh, auth: s.keys.auth }) });
      return out({ ok: true });
    }
    if (a === 'testPush') {
      const n = await push.sendToUser(db, u.id, { title: '⏱️ Time Clock', body: 'Notifications work! 🎉', url: '/' });
      return n ? out({ ok: true, sent: n }) : fail('No phone is registered for you yet. Press "Turn on notifications" first.');
    }

    // ---- ADMIN ONLY ----
    needAdmin();
    if (a === 'team') {
      const users = (await db('tc_users?select=*&order=id')).map(clean);
      const shifts = await db('tc_shifts?punch_in=gte.' + dayStart(now).toISOString() + '&select=*');
      return out({ users, shifts, allowed, manual, beacon, ip });
    }
    if (a === 'sendMessage') {
      const text = String(b.message || '').trim().slice(0, 200);
      if (!text) return fail('Type a message first.');
      let q = 'tc_users?is_active=eq.true&select=id,display_name';
      q += b.userId === 'all' ? '&id=neq.' + u.id : '&id=eq.' + parseInt(b.userId, 10);
      const reached = [], missed = [];
      for (const t of await db(q)) {
        const n = await push.sendToUser(db, t.id, { title: '💬 Message from ' + u.display_name, body: text, url: '/', tag: 'msg-' + now.getTime() });
        (n ? reached : missed).push(t.display_name);
      }
      return out({ ok: true, reached, missed });
    }
    if (a === 'beacon') {
      if (!ip) return fail('Could not read your network address.');
      if (beacon[0] !== myN) await setKey('beacon_ips', [myN].concat(beacon.filter(x => x !== myN)).slice(0, 4).join(','));
      return out({ ok: true, ip: myN });
    }
    if (a === 'createUser') {
      const un = String(b.username || '').trim().toLowerCase();
      if (!/^[a-z0-9_]{2,20}$/.test(un)) return fail('Username: 2-20 letters/numbers.');
      if (String(b.password || '').length < 4) return fail('Password must be at least 4 characters.');
      await db('tc_users', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ username: un, display_name: String(b.displayName || un).trim(), password_hash: sha(String(b.password)), hourly_rate: parseFloat(b.rate) || 0, is_admin: !!b.isAdmin }) });
      return out({ ok: true });
    }
    if (a === 'setRate') {
      const r = parseFloat(b.rate); if (isNaN(r) || r < 0) return fail('Invalid rate.');
      await db('tc_users?id=eq.' + parseInt(b.userId, 10), { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ hourly_rate: r }) });
      return out({ ok: true });
    }
    if (a === 'setActive') {
      if (parseInt(b.userId, 10) === u.id) return fail("You can't deactivate yourself.");
      await db('tc_users?id=eq.' + parseInt(b.userId, 10), { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ is_active: !!b.active }) });
      return out({ ok: true });
    }
    if (a === 'clockOut') {
      const uid = parseInt(b.userId, 10);
      await db('tc_shifts?user_id=eq.' + uid + '&punch_out=is.null', { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ punch_out: now.toISOString() }) });
      await db('tc_users?id=eq.' + uid, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ locked_until: new Date(now.getTime() + LOCK_MS).toISOString() }) });
      return out({ ok: true });
    }
    if (a === 'punchInFor') {
      const uid = parseInt(b.userId, 10);
      const tu = (await db('tc_users?id=eq.' + uid + '&is_active=eq.true&select=hourly_rate'))[0];
      if (!tu) return fail('User not found or disabled.');
      if (!inWindow) return fail('Punch-in is only open 8:00 AM to 9:15 PM (Lebanon time).');
      try {
        await db('tc_shifts', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ user_id: uid, punch_in: now.toISOString(), last_confirm: now.toISOString(), last_net: now.toISOString(), rate: tu.hourly_rate }) });
      } catch (e) { if (isDup(e)) return fail('They are already punched in.'); throw e; }
      await db('tc_users?id=eq.' + uid, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ locked_until: null }) });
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
      // Never double count: refuse if any counted or running shift overlaps this time
      const clash = await db('tc_shifts?user_id=eq.' + uid + '&punch_in=lt.' + enc(sOut) + '&or=(punch_out.is.null,punch_out.gt.' + enc(sIn) + ')&select=punch_in,punch_out&limit=1');
      if (clash.length) return fail('That overlaps time already counted for this person (' + fmt(clash[0].punch_in) + ' to ' + (clash[0].punch_out ? fmt(clash[0].punch_out) : 'now, still running') + '). Pick a time that is not already counted.');
      await db('tc_shifts', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ user_id: uid, punch_in: sIn.toISOString(), punch_out: sOut.toISOString(), last_confirm: sOut.toISOString(), last_net: sOut.toISOString(), rate: usr.hourly_rate, manual: true }) });
      return out({ ok: true });
    }
    if (a === 'deleteShift') {
      await db('tc_shifts?id=eq.' + parseInt(b.shiftId, 10), { method: 'DELETE', headers: { Prefer: 'return=minimal' } });
      return out({ ok: true });
    }

    // ---- PAYROLL ----
    const payroll = async (from, to) => db('rpc/tc_payroll', { method: 'POST', body: JSON.stringify({ p_from: from.toISOString(), p_to: to.toISOString() }) });
    if (a === 'payroll') {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(b.from || '') || !/^\d{4}-\d{2}-\d{2}$/.test(b.to || '')) return fail('Pick both dates.');
      const f = beirutToUtc(b.from, '00:00'), t = new Date(beirutToUtc(b.to, '00:00').getTime() + 86400000);
      if (t <= f) return fail('"To" must be the same day or later than "From".');
      const rows = (await payroll(f, t)).map(r => ({
        id: r.user_id, name: r.name, active: r.is_active,
        earned_all: r2(r.earned_all), paid_all: r2(r.paid_all), owed: r2(r.earned_all - r.paid_all),
        earned_range: r2(r.earned_range), hours_range: parseFloat(r.hours_range) || 0
      })).filter(r => r.active || r.owed > 0.004);
      const totals = { owed: r2(rows.reduce((s, r) => s + r.owed, 0)), earned_range: r2(rows.reduce((s, r) => s + r.earned_range, 0)) };
      return out({ rows, totals });
    }
    if (a === 'payments') {
      const list = await db('tc_payments?user_id=eq.' + parseInt(b.userId, 10) + '&order=paid_at.desc&limit=50&select=*,by:tc_users!tc_payments_paid_by_fkey(display_name)');
      return out({ payments: list });
    }
    if (a === 'pay') {
      const uid = parseInt(b.userId, 10), amt = r2(b.amount);
      if (!(amt > 0)) return fail('Enter a valid amount.');
      const row = (await payroll(new Date(0), now)).find(x => x.user_id === uid);
      if (!row) return fail('User not found.');
      const owed = r2(row.earned_all - row.paid_all);
      if (amt > owed + 0.005) return fail('You only owe $' + owed.toFixed(2) + '. You cannot pay more than that.');
      const since = new Date(now.getTime() - 15000).toISOString();
      const dup = await db('tc_payments?user_id=eq.' + uid + '&amount=eq.' + amt + '&paid_at=gt.' + encodeURIComponent(since) + '&select=id&limit=1');
      if (dup.length) return fail('This exact payment was just recorded. Check the history below.');
      await db('tc_payments', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ user_id: uid, amount: amt, note: String(b.note || '').slice(0, 200) || null, paid_by: u.id }) });
      return out({ ok: true });
    }
    if (a === 'undoPay') {
      await db('tc_payments?id=eq.' + parseInt(b.paymentId, 10), { method: 'DELETE', headers: { Prefer: 'return=minimal' } });
      return out({ ok: true });
    }

    // ---- STORE NETWORK ----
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
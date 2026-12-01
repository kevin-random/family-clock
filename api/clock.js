// Family Time Clock - server (Vercel serverless function)
// Env vars needed on Vercel: SUPABASE_URL, SUPABASE_SECRET_KEY
const crypto = require('crypto');
const SB = process.env.SUPABASE_URL || 'https://ptwioyeqvwiyqzchyrgr.supabase.co';
const SK = process.env.SUPABASE_SECRET_KEY;
const OPEN_MIN = 8 * 60;          // 8:00 AM
const CLOSE_MIN = 21 * 60 + 15;   // 9:15 PM
const sha = s => crypto.createHash('sha256').update(s).digest('hex');

async function db(path, opt = {}) {
  const r = await fetch(SB.replace(/\/$/, '') + '/rest/v1/' + path, Object.assign({}, opt, {
    headers: Object.assign({ apikey: SK, 'Content-Type': 'application/json', Prefer: 'return=representation' }, opt.headers || {})
  }));
  const t = await r.text();
  if (!r.ok) throw new Error(t);
  return t ? JSON.parse(t) : null;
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

    const st = await db('tc_settings?key=eq.allowed_ips&select=value');
    const allowed = ((st[0] && st[0].value) || '').split(',').map(x => x.trim()).filter(Boolean);
    const onNet = allowed.includes(ip);
    const p = bp(now), mins = p.hour * 60 + p.minute;
    const inWindow = mins >= OPEN_MIN && mins < CLOSE_MIN;
    const needNet = () => { if (!onNet) throw new Error('You must be on the store wifi to do this.'); };
    const openShift = async uid => (await db('tc_shifts?user_id=eq.' + uid + '&punch_out=is.null&select=*'))[0] || null;
    const clean = x => { const c = Object.assign({}, x); delete c.password_hash; return c; };

    if (a === 'me') {
      const today = await db('tc_shifts?user_id=eq.' + u.id + '&punch_in=gte.' + dayStart(now).toISOString() + '&order=punch_in');
      return out({ user: clean(u), open: await openShift(u.id), today, onNet, inWindow, ip });
    }
    if (a === 'punchIn') {
      needNet();
      if (!inWindow) return fail("You can't punch in at these hours. Punching in is allowed 8:00 AM to 9:15 PM (Lebanon time).");
      if (await openShift(u.id)) return fail('You are already punched in.');
      const fresh = (await db('tc_users?id=eq.' + u.id + '&select=hourly_rate'))[0];
      await db('tc_shifts', { method: 'POST', body: JSON.stringify({ user_id: u.id, punch_in: now.toISOString(), last_confirm: now.toISOString(), rate: fresh.hourly_rate }) });
      return out({ ok: true });
    }
    if (a === 'punchOut') {
      needNet(); const o = await openShift(u.id); if (!o) return fail('You are not punched in.');
      await db('tc_shifts?id=eq.' + o.id, { method: 'PATCH', body: JSON.stringify({ punch_out: now.toISOString() }) });
      return out({ ok: true });
    }
    if (a === 'still') {
      needNet(); const o = await openShift(u.id); if (!o) return fail('You are not punched in.');
      await db('tc_shifts?id=eq.' + o.id, { method: 'PATCH', body: JSON.stringify({ last_confirm: now.toISOString() }) });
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
      return out({ users, shifts, allowed });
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
      await db('tc_shifts?user_id=eq.' + parseInt(b.userId, 10) + '&punch_out=is.null', { method: 'PATCH', body: JSON.stringify({ punch_out: now.toISOString() }) });
      return out({ ok: true });
    }
    if (a === 'addNetwork') {
      if (!ip) return fail('Could not read your network address.');
      const list = b.reset ? [ip] : Array.from(new Set(allowed.concat(ip)));
      await db('tc_settings?on_conflict=key', { method: 'POST', headers: { Prefer: 'resolution=merge-duplicates,return=minimal' }, body: JSON.stringify({ key: 'allowed_ips', value: list.join(',') }) });
      return out({ ok: true, allowed: list });
    }
    return fail('Unknown action.');
  } catch (e) { return fail(e.message || 'Server error', 400); }
};

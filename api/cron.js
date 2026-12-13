// Called every 2 minutes by Supabase (pg_cron). Closes forgotten shifts and sends reminders to locked phones.
const { db } = require('./_db');
const push = require('./_push');
module.exports = async (req, res) => {
  const secret = process.env.CRON_SECRET || 'fd4610e303a597fec3c866fd8bf8c918087f090d40dce62d';
  const given = (req.headers.authorization || '').replace(/^Bearer\s+/i, '') || (req.query && req.query.key);
  if (!secret || given !== secret) return res.status(401).json({ error: 'Not allowed' });
  try {
    await db('rpc/tc_closeout', { method: 'POST', body: '{}' });
    const now = Date.now(), open = await db('tc_shifts?punch_out=is.null&select=id,user_id,last_confirm,reminded_at');
    let sent = 0;
    for (const s of open) {
      const lc = new Date(s.last_confirm).getTime(), since = now - lc, rem = s.reminded_at ? new Date(s.reminded_at).getTime() : 0;
      if (since >= 3600000 && (rem < lc || now - rem >= 55 * 60000)) {
        const left = Math.max(0, Math.round((3 * 3600000 - since) / 60000));
        sent += await push.sendToUser(db, s.user_id, { title: '⏰ Still working?', body: 'Tap to confirm. If you don\'t, your shift is cut back to your last check-in in ' + left + ' min.', url: '/?still=1', tag: 'still' });
        await db('tc_shifts?id=eq.' + s.id, { method: 'PATCH', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({ reminded_at: new Date().toISOString() }) });
      }
    }
    return res.status(200).json({ ok: true, open: open.length, sent });
  } catch (e) { return res.status(500).json({ error: e.message }); }
};

// Shared database helper (files starting with _ are not public routes)
const SB = process.env.SUPABASE_URL || 'https://ptwioyeqvwiyqzchyrgr.supabase.co';
const SK = process.env.SUPABASE_SECRET_KEY;
async function db(path, opt = {}) {
  const r = await fetch(SB.replace(/\/$/, '') + '/rest/v1/' + path, Object.assign({}, opt, {
    headers: Object.assign({ apikey: SK, 'Content-Type': 'application/json', Prefer: 'return=representation' }, opt.headers || {})
  }));
  const t = await r.text();
  if (!r.ok) throw new Error(t);
  return t ? JSON.parse(t) : null;
}
module.exports = { db, SB, SK };
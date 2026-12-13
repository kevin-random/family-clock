// Sends real push notifications to phones (works when the site is closed)
const webpush = require('web-push');
let ready = false;
function init() {
  if (ready) return;
  const pub = process.env.VAPID_PUBLIC_KEY || 'BKVynt7fmfItIj6IOrBFG1ImxsBc9S_UcQcx856U4kid6Ul4BNG_DPLSDzYQL22cFIt4c5_LHWLjrZOOAHTdeZU', priv = process.env.VAPID_PRIVATE_KEY || '0cPlEooOxwVwLn1BErytzGS50FwhZj6wG9oVMiziwJM';
  if (!pub || !priv) throw new Error('VAPID_PUBLIC_KEY / VAPID_PRIVATE_KEY are missing on Vercel.');
  webpush.setVapidDetails('mailto:admin@example.com', pub, priv);
  ready = true;
}
async function sendToSubs(db, subs, payload) {
  init(); let sent = 0;
  await Promise.all(subs.map(async s => {
    try {
      await webpush.sendNotification({ endpoint: s.endpoint, keys: { p256dh: s.p256dh, auth: s.auth } }, JSON.stringify(payload), { TTL: 3600, urgency: 'high' });
      sent++;
    } catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) await db('tc_push?id=eq.' + s.id, { method: 'DELETE' }).catch(() => {});
    }
  }));
  return sent;
}
async function sendToUser(db, uid, payload) {
  return sendToSubs(db, await db('tc_push?user_id=eq.' + uid + '&select=*'), payload);
}
module.exports = { sendToSubs, sendToUser };

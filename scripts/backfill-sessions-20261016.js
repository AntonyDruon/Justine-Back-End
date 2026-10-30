// Rattrapage unique (16/10/2026) : regroupe les anciens événements en visites
// (même navigateur, moins de 30 min d'écart) et calcule la source normalisée.
require('dotenv').config();
const mysql = require('mysql2/promise');

function normalizeSource(referrer) {
  const ref = String(referrer || '').trim().toLowerCase();
  if (!ref) return 'Accès direct';
  let host = ref;
  try { host = new URL(ref).hostname || ref; } catch (e) { host = ref.replace(/^[a-z-]+:\/\//, '').split('/')[0]; }
  host = host.replace(/^www\./, '');
  if (/linkedin|lnkd\.in/.test(ref)) return 'LinkedIn';
  if (/(^|\.)google\./.test(host)) return 'Google';
  if (/(^|\.)bing\.com$/.test(host)) return 'Bing';
  if (/justinepalloleduc-avocat\.fr$/.test(host)) return 'Interne';
  return host.slice(0, 60);
}

(async () => {
  const db = await mysql.createConnection({
    host: process.env.DB_HOST, user: process.env.DB_USER,
    password: process.env.DB_PASSWORD, database: process.env.DB_NAME,
  });
  const [rows] = await db.query(
    'SELECT id, user_agent, referrer, UNIX_TIMESTAMP(created_at) AS ts FROM analytics_events WHERE session_id IS NULL ORDER BY user_agent, created_at'
  );
  let n = 0; let lastUa = null; let lastTs = 0; let sid = null;
  for (const r of rows) {
    if (r.user_agent !== lastUa || r.ts - lastTs > 1800) { n += 1; sid = `ancien-${String(n).padStart(4, '0')}`; }
    lastUa = r.user_agent; lastTs = r.ts;
    await db.query('UPDATE analytics_events SET session_id = ?, source = ? WHERE id = ?', [sid, normalizeSource(r.referrer), r.id]);
  }
  console.log(`${rows.length} événements, ${n} visites reconstituées`);
  await db.end();
})();

// Budget Folders backend: permanent accounts (SQLite), hashed PINs, persistent sessions, daily backups.
const express = require('express'), Database = require('better-sqlite3'), bcrypt = require('bcryptjs');
const crypto = require('crypto'), path = require('path'), fs = require('fs');

const PORT = process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || path.join(__dirname, 'data'); // MUST point to a persistent disk in production
fs.mkdirSync(path.join(DIR, 'backups'), { recursive: true });

const db = new Database(path.join(DIR, 'budget.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  pin_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS budgets(
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  json TEXT NOT NULL, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL);`);

const q = {
  userByCode: db.prepare('SELECT * FROM users WHERE code=?'),
  addUser: db.prepare('INSERT INTO users(code,name,pin_hash) VALUES(?,?,?)'),
  getBudget: db.prepare('SELECT json FROM budgets WHERE user_id=?'),
  putBudget: db.prepare(`INSERT INTO budgets(user_id,json) VALUES(?,?)
    ON CONFLICT(user_id) DO UPDATE SET json=excluded.json, updated_at=CURRENT_TIMESTAMP`),
  addSession: db.prepare('INSERT INTO sessions VALUES(?,?,?)'),
  session: db.prepare('SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?'),
  delSession: db.prepare('DELETE FROM sessions WHERE token_hash=?'),
  purge: db.prepare('DELETE FROM sessions WHERE expires_at<=?'),
};

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const SESSION_MS = 90 * 24 * 3600 * 1000;
const newCode = () => { const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; let c = 'BF-';
  for (const b of crypto.randomBytes(8)) c += A[b % A.length]; return c; };
function startSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  q.addSession.run(sha(token), userId, Date.now() + SESSION_MS);
  return token;
}

// Brute-force protection: 8 failed logins per IP per 15 min.
const fails = new Map();
const blocked = ip => { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 15 * 60000; };
const fail = ip => { const f = fails.get(ip); fails.set(ip, f && Date.now() - f.t < 15 * 60000 ? { n: f.n + 1, t: f.t } : { n: 1, t: Date.now() }); };

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '2mb' }));

const auth = (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const s = t && q.session.get(sha(t), Date.now());
  if (!s) return res.status(401).json({ error: 'Session expired. Please sign in again.' });
  req.userId = s.user_id; req.tokenHash = sha(t); next();
};
const emptyData = income => ({ income, folders: [], transactions: [], monthClosures: {},
  cycleStart: '', cycleEnd: '', lastCycleReport: null, cycleHistory: [] });

app.post('/api/register', async (req, res) => {
  const { name, income, pin } = req.body || {};
  if (!name?.trim() || !/^\d{6}$/.test(pin || '') || !(Number(income) >= 0))
    return res.status(400).json({ error: 'Enter name, income and a 6-digit PIN.' });
  const hash = await bcrypt.hash(pin, 12);
  let code, id;
  for (let i = 0; i < 5 && !id; i++) {
    code = newCode();
    try { id = q.addUser.run(code, name.trim().slice(0, 60), hash).lastInsertRowid; } catch (e) { if (i === 4) throw e; }
  }
  const data = emptyData(Number(income));
  q.putBudget.run(id, JSON.stringify(data));
  res.json({ accountCode: code, token: startSession(id), data });
});

app.post('/api/login', async (req, res) => {
  if (blocked(req.ip)) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  const { accountCode, pin } = req.body || {};
  const u = q.userByCode.get(String(accountCode || '').trim().toUpperCase());
  const ok = await bcrypt.compare(String(pin || ''), u ? u.pin_hash : '$2a$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidi');
  if (!u || !ok) { fail(req.ip); return res.status(401).json({ error: 'Account code or PIN is incorrect.' }); }
  fails.delete(req.ip);
  const row = q.getBudget.get(u.id);
  res.json({ accountCode: u.code, token: startSession(u.id), data: row ? JSON.parse(row.json) : emptyData(0) });
});

app.get('/api/data', auth, (req, res) => {
  const row = q.getBudget.get(req.userId);
  res.json({ data: row ? JSON.parse(row.json) : emptyData(0) });
});

app.put('/api/data', auth, (req, res) => {
  const d = req.body?.data;
  if (!d || !Array.isArray(d.folders) || !Array.isArray(d.transactions))
    return res.status(400).json({ error: 'Invalid data.' });
  q.putBudget.run(req.userId, JSON.stringify(d));
  res.json({ ok: true });
});

app.post('/api/logout', auth, (req, res) => { q.delSession.run(req.tokenHash); res.json({ ok: true }); });
app.get('/health', (_, res) => res.json({ ok: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use((e, _req, res, _next) => { console.error(e); res.status(500).json({ error: 'Server error. Please retry.' }); });

// Daily backup (keeps last 14) + expired-session cleanup.
async function maintenance() {
  try {
    q.purge.run(Date.now());
    await db.backup(path.join(DIR, 'backups', `budget-${new Date().toISOString().slice(0, 10)}.db`));
    const files = fs.readdirSync(path.join(DIR, 'backups')).sort();
    files.slice(0, Math.max(0, files.length - 14)).forEach(f => fs.unlinkSync(path.join(DIR, 'backups', f)));
  } catch (e) { console.error('maintenance failed', e); }
}
maintenance(); setInterval(maintenance, 24 * 3600 * 1000);
app.listen(PORT, () => console.log('Budget Folders running on :' + PORT + ' | data dir: ' + DIR));

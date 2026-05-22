const express = require('express');
const Database = require('better-sqlite3');
const path = require('path');

const app = express();
const PORT = 3000;

const db = new Database(path.join(__dirname, 'data.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password1 TEXT NOT NULL,
    password2 TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

const ADMIN_PASSWORD = 'admin123';

app.post('/api/submit', (req, res) => {
  const { password1, password2 } = req.body;
  if (!password1 || !password2) {
    return res.status(400).json({ error: 'Her iki alan da doldurulmalıdır.' });
  }
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  const ua = req.headers['user-agent'] || '';
  db.prepare('INSERT INTO submissions (password1, password2, ip_address, user_agent) VALUES (?, ?, ?, ?)')
    .run(password1, password2, ip, ua);
  res.json({ success: true });
});

app.post('/api/admin/login', (req, res) => {
  const { password } = req.body;
  if (password === ADMIN_PASSWORD) {
    res.json({ success: true, token: Buffer.from('admin:' + Date.now()).toString('base64') });
  } else {
    res.status(401).json({ error: 'Yanlış şifre.' });
  }
});

app.get('/api/admin/submissions', (req, res) => {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Basic ')) {
    return res.status(401).json({ error: 'Yetkisiz erişim.' });
  }
  const token = auth.replace('Basic ', '');
  try {
    const decoded = Buffer.from(token, 'base64').toString();
    if (!decoded.startsWith('admin:')) {
      return res.status(401).json({ error: 'Geçersiz token.' });
    }
  } catch {
    return res.status(401).json({ error: 'Geçersiz token.' });
  }
  const rows = db.prepare('SELECT * FROM submissions ORDER BY created_at DESC').all();
  res.json(rows);
});

app.delete('/api/admin/submissions/all', (req, res) => {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Basic ')) {
    return res.status(401).json({ error: 'Yetkisiz erişim.' });
  }
  db.prepare('DELETE FROM submissions').run();
  res.json({ success: true });
});

app.delete('/api/admin/submissions/:id', (req, res) => {
  const auth = req.headers['authorization'];
  if (!auth || !auth.startsWith('Basic ')) {
    return res.status(401).json({ error: 'Yetkisiz erişim.' });
  }
  db.prepare('DELETE FROM submissions WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

app.listen(PORT, () => {
  console.log(`Sunucu çalışıyor: http://localhost:${PORT}`);
  console.log(`Admin panel: http://localhost:${PORT}/admin.html`);
  console.log(`Admin şifresi: ${ADMIN_PASSWORD}`);
});

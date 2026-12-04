const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');

const db = new Database('shop.db');
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','customer'))
);
CREATE TABLE IF NOT EXISTS products(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  price REAL NOT NULL,
  stock INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  total REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'новый',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS order_items(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id INTEGER,
  name TEXT NOT NULL,
  price REAL NOT NULL,
  qty INTEGER NOT NULL
);
`);

// ---------- пароли и сессии ----------
const hash = (pw, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pw, salt, 32).toString('hex');
const verify = (pw, stored) => {
  const [salt] = stored.split(':');
  return crypto.timingSafeEqual(Buffer.from(hash(pw, salt)), Buffer.from(stored));
};
const sessions = new Map(); // token -> {id, username, role}

// ---------- начальные данные ----------
if (!db.prepare('SELECT 1 FROM users LIMIT 1').get()) {
  db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)')
    .run('admin', hash('admin123'), 'admin');
  const ins = db.prepare('INSERT INTO products(name,category,description,price,stock) VALUES(?,?,?,?,?)');
  [
    ['Футбольный мяч Pro', 'Футбол', 'Размер 5, термосшивка', 2490, 30],
    ['Гантели 2×5 кг', 'Фитнес', 'Разборные, обрезиненные', 3190, 20],
    ['Коврик для йоги', 'Йога', '183×61 см, 6 мм', 1290, 45],
    ['Беговые кроссовки Runner', 'Бег', 'Лёгкие, амортизация', 6990, 15],
    ['Скакалка скоростная', 'Фитнес', 'Стальной трос, подшипники', 590, 80],
    ['Ракетка для тенниса', 'Теннис', 'Графит, 285 г', 4590, 12],
  ].forEach(p => ins.run(...p));
}

// ---------- сервер ----------
const app = express();
app.use(express.json());
app.use(express.static('public'));

const auth = (req, res, next) => {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const u = sessions.get(t);
  if (!u) return res.status(401).json({ error: 'Требуется вход' });
  req.user = u;
  next();
};
const adminOnly = (req, res, next) =>
  req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Только для администратора' });

// --- авторизация ---
app.post('/api/register', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password || password.length < 4)
    return res.status(400).json({ error: 'Укажите логин и пароль (от 4 символов)' });
  try {
    const r = db.prepare('INSERT INTO users(username,password,role) VALUES(?,?,?)')
      .run(username.trim(), hash(password), 'customer');
    login(res, { id: r.lastInsertRowid, username: username.trim(), role: 'customer' });
  } catch {
    res.status(409).json({ error: 'Логин уже занят' });
  }
});
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username || '');
  if (!u || !verify(password || '', u.password))
    return res.status(401).json({ error: 'Неверный логин или пароль' });
  login(res, { id: u.id, username: u.username, role: u.role });
});
function login(res, user) {
  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, user);
  res.json({ token, user });
}
app.post('/api/logout', auth, (req, res) => {
  sessions.delete(req.headers.authorization.replace('Bearer ', ''));
  res.json({ ok: true });
});

// --- товары: читать могут все, менять только админ (CRUD) ---
app.get('/api/products', (req, res) =>
  res.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all()));

const validProduct = b => b && b.name && Number(b.price) >= 0 && Number.isInteger(Number(b.stock)) && Number(b.stock) >= 0;

app.post('/api/products', auth, adminOnly, (req, res) => {
  if (!validProduct(req.body)) return res.status(400).json({ error: 'Некорректные данные' });
  const { name, category = '', description = '', price, stock } = req.body;
  const r = db.prepare('INSERT INTO products(name,category,description,price,stock) VALUES(?,?,?,?,?)')
    .run(name, category, description, +price, +stock);
  res.status(201).json({ id: r.lastInsertRowid });
});
app.put('/api/products/:id', auth, adminOnly, (req, res) => {
  if (!validProduct(req.body)) return res.status(400).json({ error: 'Некорректные данные' });
  const { name, category = '', description = '', price, stock } = req.body;
  const r = db.prepare('UPDATE products SET name=?,category=?,description=?,price=?,stock=? WHERE id=?')
    .run(name, category, description, +price, +stock, req.params.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});
app.delete('/api/products/:id', auth, adminOnly, (req, res) => {
  const r = db.prepare('DELETE FROM products WHERE id=?').run(req.params.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});

// --- заказы ---
// покупатель: создаёт и видит только свои; админ: видит все, меняет статус, удаляет
app.post('/api/orders', auth, (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length) return res.status(400).json({ error: 'Корзина пуста' });
  const tx = db.transaction(() => {
    let total = 0;
    const lines = items.map(({ product_id, qty }) => {
      qty = parseInt(qty);
      const p = db.prepare('SELECT * FROM products WHERE id=?').get(product_id);
      if (!p || qty < 1) throw new Error('Товар не найден');
      if (p.stock < qty) throw new Error(`Недостаточно на складе: ${p.name}`);
      total += p.price * qty;
      return { p, qty };
    });
    const o = db.prepare('INSERT INTO orders(user_id,total) VALUES(?,?)').run(req.user.id, total);
    for (const { p, qty } of lines) {
      db.prepare('INSERT INTO order_items(order_id,product_id,name,price,qty) VALUES(?,?,?,?,?)')
        .run(o.lastInsertRowid, p.id, p.name, p.price, qty);
      db.prepare('UPDATE products SET stock=stock-? WHERE id=?').run(qty, p.id);
    }
    return o.lastInsertRowid;
  });
  try { res.status(201).json({ id: tx() }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});

app.get('/api/orders', auth, (req, res) => {
  const rows = req.user.role === 'admin'
    ? db.prepare('SELECT o.*, u.username FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.id DESC').all()
    : db.prepare('SELECT o.*, ? AS username FROM orders o WHERE user_id=? ORDER BY o.id DESC').all(req.user.username, req.user.id);
  const itemsStmt = db.prepare('SELECT name, price, qty FROM order_items WHERE order_id=?');
  res.json(rows.map(o => ({ ...o, items: itemsStmt.all(o.id) })));
});
app.put('/api/orders/:id', auth, adminOnly, (req, res) => {
  const status = req.body?.status;
  if (!['новый', 'в обработке', 'отправлен', 'выполнен'].includes(status))
    return res.status(400).json({ error: 'Неверный статус' });
  const r = db.prepare('UPDATE orders SET status=? WHERE id=?').run(status, req.params.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});
app.delete('/api/orders/:id', auth, adminOnly, (req, res) => {
  const r = db.prepare('DELETE FROM orders WHERE id=?').run(req.params.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`SportShop: http://localhost:${PORT}  (admin / admin123)`));

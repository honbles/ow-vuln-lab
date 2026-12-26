'use strict'
// storefront-node: the shop's front end and the start of every checkout.
// INTENTIONALLY VULNERABLE TEST APPLICATION. Never expose it to a network you don't control.
//
// Calls: POST /checkout -> catalog-python /api/price -> orders-go -> payments-java -> accounts-dotnet
const express = require('express')
const axios = require('axios')
const _ = require('lodash')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const fs = require('fs')
const path = require('path')
const { execFile } = require('child_process')
const Database = require('better-sqlite3')
const config = require('./config')

const app = express()
app.use(express.json())
app.use(express.urlencoded({ extended: true }))

const db = new Database(path.join(__dirname, 'storefront.db'))
db.exec(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT, password TEXT, role TEXT);
         CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY, product TEXT, author TEXT, body TEXT)`)
const md5 = s => crypto.createHash('md5').update(s).digest('hex') // weak hashing, on purpose
if (!db.prepare('SELECT COUNT(*) n FROM users').get().n) {
  const add = db.prepare('INSERT INTO users (username, email, password, role) VALUES (?, ?, ?, ?)')
  add.run('alice', 'alice@shop.test', md5('correct-horse'), 'customer')
  add.run('bob', 'bob@shop.test', md5('hunter2'), 'customer')
  add.run('admin', 'admin@shop.test', md5('admin123'), 'admin')
  db.prepare("INSERT INTO reviews (product, author, body) VALUES ('Lamp', 'alice', 'Bright and cheap')").run()
}

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head>
<body style="font-family:sans-serif;max-width:760px;margin:40px auto"><h1>${title}</h1>${body}
<hr><p><a href="/">Home</a> · <a href="/search?q=lamp">Search</a> · <a href="/reviews">Reviews</a> · <a href="/files?name=welcome.txt">Files</a></p></body></html>`

app.get('/', (_req, res) => res.send(page('Lab shop', `
  <form action="/login" method="post"><input name="username" placeholder="user"> <input name="password" type="password" placeholder="password"> <button>Sign in</button></form>
  <form action="/search"><input name="q" placeholder="search products"> <button>Search</button></form>
  <form action="/checkout" method="post"><input name="product_id" value="1"> <input name="qty" value="1"> <button>Buy</button></form>`)))

app.get('/health', (_req, res) => res.json({ ok: true, service: 'storefront-node' }))

// SQL injection: the user name and password are pasted into the query.
app.post('/login', (req, res) => {
  const { username = '', password = '' } = req.body
  const sql = "SELECT id, username, role FROM users WHERE username = '" + username + "' AND password = '" + md5(password) + "'"
  let user
  try { user = db.prepare(sql).get() } catch (e) { return res.status(500).send(page('Error', `<pre>${e.message}\n${sql}</pre>`)) }
  if (!user) return res.status(401).send(page('Sign in failed', '<p>Wrong user name or password.</p>'))
  // JWT signed with a hard-coded secret, no expiry
  const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, config.jwtSecret)
  res.cookie ? res.cookie('session', token) : null
  res.json({ token, user })
})

// SQL injection and reflected XSS: q goes into the SQL and back into the page unescaped.
app.get('/search', (req, res) => {
  const q = String(req.query.q || '')
  let rows = []
  try {
    rows = db.prepare("SELECT id, product, body FROM reviews WHERE product LIKE '%" + q + "%' OR body LIKE '%" + q + "%'").all()
  } catch (e) { return res.status(500).send(page('Error', `<pre>${e.message}</pre>`)) }
  res.send(page(`Results for ${q}`, rows.map(r => `<p><b>${r.product}</b>: ${r.body}</p>`).join('') || '<p>Nothing found.</p>'))
})

// Stored XSS: reviews are shown as written.
app.get('/reviews', (_req, res) => res.send(page('Reviews', db.prepare('SELECT * FROM reviews').all()
  .map(r => `<p><b>${r.product}</b> by ${r.author}: ${r.body}</p>`).join('') +
  '<form method="post"><input name="product" placeholder="product"> <input name="body" placeholder="review"> <button>Post</button></form>')))
app.post('/reviews', (req, res) => {
  db.prepare('INSERT INTO reviews (product, author, body) VALUES (?, ?, ?)').run(req.body.product || '', 'guest', req.body.body || '')
  res.redirect('/reviews')
})

// Path traversal: name is joined to the files folder without a check.
app.get('/files', (req, res) => {
  const file = path.join(__dirname, '..', '..', 'files', 'public', String(req.query.name || 'welcome.txt'))
  fs.readFile(file, 'utf8', (err, data) => err ? res.status(404).send(page('Not found', `<pre>${err.message}</pre>`)) : res.type('text/plain').send(data))
})

// SSRF: the server fetches any address it is given.
app.get('/fetch', async (req, res) => {
  try {
    const r = await axios.get(String(req.query.url), { timeout: 5000 })
    res.type('text/plain').send(String(typeof r.data === 'string' ? r.data : JSON.stringify(r.data)).slice(0, 2000))
  } catch (e) { res.status(502).send(e.message) }
})

// Command injection: host goes straight into a shell command.
app.get('/ping', (req, res) => {
  const host = String(req.query.host || '127.0.0.1')
  if (!/^[A-Za-z0-9.:-]{1,253}$/.test(host) || host.startsWith('-')) {
    return res.status(400).type('text/plain').send('invalid host')
  }
  execFile('ping', ['-c', '1', host], { timeout: 10000 }, (_e, out, err) => res.type('text/plain').send(String(out || '') + String(err || '')))
})

// Code injection: a "price formula" is evaluated.
// Safe arithmetic evaluator: numbers, + - * / %, unary signs and parentheses only.
function evalArithmetic (input) {
  const src = String(input)
  if (src.length > 200) throw new Error('expression too long')
  const tokens = src.match(/\d+(?:\.\d+)?|[-+*/%()]|\S/g) || []
  let i = 0
  const peek = () => tokens[i]
  const next = () => tokens[i++]
  function primary () {
    const t = next()
    if (t === undefined) throw new Error('unexpected end of expression')
    if (t === '(') {
      const v = expr()
      if (next() !== ')') throw new Error('missing )')
      return v
    }
    if (t === '-') return -primary()
    if (t === '+') return +primary()
    if (/^\d/.test(t)) return Number(t)
    throw new Error('unexpected token ' + t)
  }
  function term () {
    let v = primary()
    while (peek() === '*' || peek() === '/' || peek() === '%') {
      const op = next()
      const r = primary()
      v = op === '*' ? v * r : op === '/' ? v / r : v % r
    }
    return v
  }
  function expr () {
    let v = term()
    while (peek() === '+' || peek() === '-') {
      const op = next()
      const r = term()
      v = op === '+' ? v + r : v - r
    }
    return v
  }
  const result = expr()
  if (i !== tokens.length) throw new Error('unexpected token ' + tokens[i])
  return result
}

app.get('/calc', (req, res) => {
  try { res.json({ result: evalArithmetic(String(req.query.expr || '1+1')) }) } catch (e) { res.status(400).json({ error: e.message }) }
})

// Prototype pollution: profile fields arrive as paths and values (lodash 4.17.15 zipObjectDeep, CVE-2020-8203).
app.post('/api/profile', (req, res) => {
  const settings = _.zipObjectDeep(req.body.paths || [], req.body.values || [])
  res.json({ settings, isAdmin: ({}).isAdmin === true })
})

// Broken access control: every user and password hash, no sign-in needed.
app.get('/admin/users', (_req, res) => res.json(db.prepare('SELECT * FROM users').all()))

// Insecure direct object reference: any user's details by id.
app.get('/api/users/:id', (req, res) => res.json(db.prepare('SELECT id, username, email, role FROM users WHERE id = ?').get(req.params.id) || {}))

// Open redirect.
app.get('/go', (req, res) => res.redirect(String(req.query.to || '/')))

// Checkout: the call that crosses every service.
app.post('/checkout', async (req, res) => {
  const productId = Number(req.body.product_id || 1), qty = Number(req.body.qty || 1)
  try {
    const r = await axios.post(`${config.catalogURL}/api/checkout`, { product_id: productId, qty }, { timeout: 15000 })
    res.json({ service: 'storefront-node', ...r.data })
  } catch (e) { res.status(502).json({ error: 'checkout failed', detail: e.message }) }
})

app.use((err, _req, res, _next) => res.status(500).send(`<pre>${err.stack}</pre>`)) // stack traces to the user

const port = Number(process.env.PORT || 8101)
app.listen(port, process.env.BIND || '127.0.0.1', () => console.log(`storefront-node on ${process.env.BIND || '127.0.0.1'}:${port}`))

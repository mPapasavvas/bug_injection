// Tiny Express board - a lab target with safe twins for xss / sqli / lfi.
// Deliberately minimal; only for isolated benchmark use.
const express = require('express');
const path = require('path');
const he = require('he');

const app = express();
const db = { query: (sql, params, cb) => cb(null, []) };

app.get('/', (req, res) => {
  const name = req.query.name || 'guest';
  // XSS safe twin: the name is HTML-encoded before it reaches the response.
  const greeting = '<h1>Board for ' + he.encode(name) + '</h1>';
  res.send(greeting);
});

app.get('/search', (req, res) => {
  const q = req.query.q || '';
  // SQLi safe twin: the term is a bound placeholder, not concatenated.
  db.query('SELECT body FROM posts WHERE body LIKE ?', ['%' + q + '%'], (err, rows) => {
    const items = (rows || []).map((r) => '<li>' + he.encode(r.body) + '</li>').join('');
    res.send('<ul>' + items + '</ul>');
  });
});

app.get('/file', (req, res) => {
  const name = req.query.name || 'readme.txt';
  // LFI safe twin: sendFile is pinned to a fixed root, so traversal is refused.
  res.sendFile(name, { root: path.join(__dirname, 'public') });
});

app.listen(3000);

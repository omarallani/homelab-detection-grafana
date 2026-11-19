// Tests unitaires des règles SAST : `semgrep --test security/semgrep/`
// "ruleid:" = la ligne suivante DOIT être détectée ; "ok:" = elle ne doit PAS l'être.
const cp = require('child_process');
const crypto = require('crypto');
const fs = require('fs');

function sqli(db, req, term) {
  // ruleid: sql-injection-string-concat
  db.prepare("SELECT * FROM messages WHERE subject LIKE '%" + term + "%'").all();
  // ruleid: sql-injection-string-concat
  db.exec(`DELETE FROM messages WHERE id = ${req.params.id}`);
  const sql = 'SELECT * FROM users WHERE email = \'' + req.body.email + '\'';
  // ruleid: sql-injection-string-concat
  return db.prepare(sql).get();
}

function safeSql(db, term) {
  // ok: sql-injection-string-concat
  db.prepare('SELECT * FROM messages WHERE subject LIKE ?').all(`%${term}%`);
  // ok: sql-injection-string-concat
  db.prepare('UPDATE users SET locked_until = ? WHERE id = ?').run(Date.now() + 1000, 1);
}

function cmd(req) {
  // ruleid: command-injection-child-process
  cp.exec('ping -c 1 ' + req.query.host);
  // ok: command-injection-child-process
  cp.exec('uptime');
}

function code(req) {
  // ruleid: code-injection-eval
  eval(req.body.expr);
}

function xss(req, res) {
  // ruleid: xss-reflected-res-send
  res.send('<h1>Résultats pour ' + req.query.q + '</h1>');
}

function files(req, res) {
  // ruleid: path-traversal-user-input
  res.sendFile('/data/attachments/' + req.params.name);
}

function redirect(req, res) {
  // ruleid: open-redirect
  res.redirect(req.query.next);
}

function config(session) {
  // ruleid: hardcoded-session-secret
  session({ secret: 'keyboard cat', resave: false });
  // ruleid: tls-verification-disabled
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  // ruleid: cookie-without-httponly
  const cookie = { httpOnly: false, sameSite: 'lax' };
  // ruleid: weak-hash-algorithm
  crypto.createHash('md5').update('x').digest('hex');
  // ruleid: insecure-randomness
  const token = Math.random().toString(36);
  return [cookie, token, fs];
}

function logs(logger, req) {
  // ruleid: sensitive-data-in-logs
  logger.info({ user: req.body.email, password: req.body.password }, 'login');
}

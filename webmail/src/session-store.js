'use strict';
// Store de sessions persistant dans SQLite (remplace le MemoryStore par défaut
// qui fuit en mémoire et perd les sessions à chaque redéploiement).
const session = require('express-session');

class SqliteStore extends session.Store {
  constructor(db, { ttlMs = 30 * 60 * 1000 } = {}) {
    super();
    this.ttlMs = ttlMs;
    db.exec('CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL)');
    this.q = {
      get: db.prepare('SELECT data FROM sessions WHERE sid = ? AND expires > ?'),
      set: db.prepare('INSERT INTO sessions (sid, data, expires) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires = excluded.expires'),
      destroy: db.prepare('DELETE FROM sessions WHERE sid = ?'),
      touch: db.prepare('UPDATE sessions SET expires = ? WHERE sid = ?'),
      purge: db.prepare('DELETE FROM sessions WHERE expires <= ?'),
      count: db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE expires > ?'),
    };
    this.timer = setInterval(() => this.q.purge.run(Date.now()), 60 * 1000);
    this.timer.unref();
  }

  expiry(sess) {
    return sess?.cookie?.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + this.ttlMs;
  }

  get(sid, cb) {
    try {
      const row = this.q.get.get(sid, Date.now());
      cb(null, row ? JSON.parse(row.data) : null);
    } catch (err) { cb(err); }
  }

  set(sid, sess, cb = () => {}) {
    try { this.q.set.run(sid, JSON.stringify(sess), this.expiry(sess)); cb(null); } catch (err) { cb(err); }
  }

  destroy(sid, cb = () => {}) {
    try { this.q.destroy.run(sid); cb(null); } catch (err) { cb(err); }
  }

  touch(sid, sess, cb = () => {}) {
    try { this.q.touch.run(this.expiry(sess), sid); cb(null); } catch (err) { cb(err); }
  }

  activeCount() {
    return this.q.count.get(Date.now()).n;
  }
}

module.exports = SqliteStore;

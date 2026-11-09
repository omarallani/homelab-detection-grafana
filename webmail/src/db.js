'use strict';
// Accès aux données (SQLite). Toutes les requêtes sont PARAMÉTRÉES :
// c'est précisément ce que la règle SAST "sql-injection-string-concat" vérifie.
const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const BCRYPT_COST = Number(process.env.BCRYPT_COST || 10);

function open(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new Database(file);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      email         TEXT UNIQUE NOT NULL,
      display_name  TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      failed_logins INTEGER NOT NULL DEFAULT 0,
      locked_until  INTEGER
    );
    CREATE TABLE IF NOT EXISTS messages (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      folder     TEXT NOT NULL CHECK (folder IN ('inbox','sent','trash')),
      sender     TEXT NOT NULL,
      recipient  TEXT NOT NULL,
      subject    TEXT NOT NULL,
      body       TEXT NOT NULL,
      is_read    INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_messages_owner ON messages(owner_id, folder, created_at);
  `);
  return db;
}

function seed(db) {
  const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (count > 0) return;
  const users = [
    ['alice@securemail.local', 'Alice Martin', process.env.SEED_PASSWORD_ALICE || 'Alice#2026'],
    ['bob@securemail.local', 'Bob Diallo', process.env.SEED_PASSWORD_BOB || 'Bob#2026'],
    ['secops@securemail.local', 'Équipe SecOps', process.env.SEED_PASSWORD_SECOPS || 'SecOps#2026'],
  ];
  const insertUser = db.prepare('INSERT INTO users (email, display_name, password_hash) VALUES (?, ?, ?)');
  for (const [email, name, pwd] of users) insertUser.run(email, name, bcrypt.hashSync(pwd, BCRYPT_COST));

  const samples = [
    ['bob@securemail.local', 'alice@securemail.local', 'Réunion projet DevSecOps', 'Salut Alice,\n\nOn se retrouve jeudi à 10h pour faire le point sur la pipeline CI/CD et les tableaux de bord Grafana.\n\nBob'],
    ['secops@securemail.local', 'alice@securemail.local', 'Rappel : politique de mots de passe', 'Bonjour,\n\nMerci de renouveler votre mot de passe avant la fin du mois (12 caractères minimum).\n\nL\'équipe SecOps'],
    ['alice@securemail.local', 'bob@securemail.local', 'Rapport de tests de charge', 'Bob,\n\nLes résultats k6 sont disponibles dans Grafana, tableau de bord « Performance ».\n\nAlice'],
    ['bob@securemail.local', 'alice@securemail.local', 'Facture hébergement novembre', 'Bonjour,\n\nVous trouverez ci-joint la facture d\'hébergement du mois de novembre.\n\nCordialement,\nBob'],
  ];
  for (const [from, to, subject, body] of samples) deliver(db, { from, to, subject, body });

  // Compte dédié au scan DAST (environnement de test uniquement)
  if (process.env.SEED_DAST_PASSWORD) {
    insertUser.run('dast@securemail.local', 'Scanner DAST', bcrypt.hashSync(process.env.SEED_DAST_PASSWORD, BCRYPT_COST));
    deliver(db, { from: 'alice@securemail.local', to: 'dast@securemail.local', subject: 'Message de test DAST', body: 'Contenu de test pour le scan dynamique.' });
    deliver(db, { from: 'dast@securemail.local', to: 'bob@securemail.local', subject: 'Réponse de test DAST', body: 'Message envoyé par le compte de scan.' });
  }

  // Comptes dédiés aux tests de charge (environnement de test uniquement)
  const loadUsers = Number(process.env.SEED_LOAD_USERS || 0);
  if (loadUsers > 0) {
    const hash = bcrypt.hashSync(process.env.SEED_LOAD_PASSWORD || 'LoadTest#2026', BCRYPT_COST);
    const tx = db.transaction(() => {
      for (let i = 1; i <= loadUsers; i++) {
        const email = `loadtest${String(i).padStart(2, '0')}@securemail.local`;
        insertUser.run(email, `Utilisateur de test ${i}`, hash);
        deliver(db, { from: 'bob@securemail.local', to: email, subject: 'Bienvenue sur SecureMail', body: 'Compte de test de charge.' });
        deliver(db, { from: 'alice@securemail.local', to: email, subject: 'Rapport de tests de charge', body: 'Résultats disponibles dans Grafana.' });
      }
    });
    tx();
  }
}

function findUserByEmail(db, email) {
  return db.prepare('SELECT * FROM users WHERE email = ?').get(String(email).toLowerCase().trim());
}

function findUserById(db, id) {
  return db.prepare('SELECT id, email, display_name FROM users WHERE id = ?').get(id);
}

function recordLoginFailure(db, userId) {
  const row = db.prepare('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ? RETURNING failed_logins').get(userId);
  if (row && row.failed_logins >= 5) {
    // verrouillage 5 minutes après 5 échecs consécutifs
    db.prepare('UPDATE users SET locked_until = ?, failed_logins = 0 WHERE id = ?').run(Date.now() + 5 * 60 * 1000, userId);
  }
}

function resetLoginFailures(db, userId) {
  db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?').run(userId);
}

function listMessages(db, ownerId, folder) {
  return db
    .prepare('SELECT id, sender, recipient, subject, is_read, created_at FROM messages WHERE owner_id = ? AND folder = ? ORDER BY id DESC LIMIT 200')
    .all(ownerId, folder);
}

function countUnread(db, ownerId) {
  return db.prepare("SELECT COUNT(*) AS n FROM messages WHERE owner_id = ? AND folder = 'inbox' AND is_read = 0").get(ownerId).n;
}

function getMessage(db, ownerId, id) {
  // le filtre owner_id empêche l'accès aux messages d'un autre utilisateur (IDOR)
  return db.prepare('SELECT * FROM messages WHERE id = ? AND owner_id = ?').get(id, ownerId);
}

function markRead(db, ownerId, id) {
  db.prepare('UPDATE messages SET is_read = 1 WHERE id = ? AND owner_id = ?').run(id, ownerId);
}

function moveToTrash(db, ownerId, id) {
  return db.prepare("UPDATE messages SET folder = 'trash' WHERE id = ? AND owner_id = ?").run(id, ownerId).changes;
}

function searchMessages(db, ownerId, term, sort = 'id') {
  // tri dynamique SANS concaténation : la colonne est choisie dans la requête paramétrée
  const pattern = `%${term}%`;
  return db
    .prepare(
      `SELECT id, sender, recipient, subject, is_read, created_at, folder FROM messages
       WHERE owner_id = ? AND folder != 'trash' AND (subject LIKE ? OR body LIKE ? OR sender LIKE ?)
       ORDER BY CASE ? WHEN 'date' THEN created_at WHEN 'sujet' THEN subject WHEN 'expediteur' THEN sender ELSE id END DESC
       LIMIT 100`,
    )
    .all(ownerId, pattern, pattern, pattern, sort);
}

function deliver(db, { from, to, subject, body }) {
  const sender = findUserByEmail(db, from);
  const recipient = findUserByEmail(db, to);
  if (!recipient) return { ok: false, error: 'Destinataire inconnu' };
  const insert = db.prepare('INSERT INTO messages (owner_id, folder, sender, recipient, subject, body, is_read) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const tx = db.transaction(() => {
    insert.run(recipient.id, 'inbox', from, recipient.email, subject, body, 0);
    if (sender) insert.run(sender.id, 'sent', from, recipient.email, subject, body, 1);
  });
  tx();
  return { ok: true };
}

module.exports = {
  open,
  seed,
  findUserByEmail,
  findUserById,
  recordLoginFailure,
  resetLoginFailures,
  listMessages,
  countUnread,
  getMessage,
  markRead,
  moveToTrash,
  searchMessages,
  deliver,
};

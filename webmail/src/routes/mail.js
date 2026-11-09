'use strict';
const express = require('express');
const store = require('../db');
const logger = require('../logger');
const metrics = require('../metrics');

const router = express.Router();
const FOLDERS = { inbox: 'Boîte de réception', sent: 'Envoyés', trash: 'Corbeille' };
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;

function requireAuth(req, res, next) {
  if (!res.locals.user) return res.redirect('/login');
  next();
}

router.get(['/inbox', '/sent', '/trash'], requireAuth, (req, res) => {
  const folder = req.path.slice(1);
  const messages = store.listMessages(req.app.locals.db, res.locals.user.id, folder);
  res.render('folder', { title: FOLDERS[folder], folder, folders: FOLDERS, messages, query: '', flash: req.query.sent ? 'Message envoyé.' : null });
});

router.get('/mail/:id', requireAuth, (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  const db = req.app.locals.db;
  const message = Number.isInteger(id) ? store.getMessage(db, res.locals.user.id, id) : null;
  if (!message) {
    metrics.securityEvents.inc({ type: 'forbidden_access' });
    logger.warn({ event: 'message_not_found_or_forbidden', user: res.locals.user.email, message_id: req.params.id }, 'Accès à un message inexistant ou non autorisé');
    return res.status(404).render('error', { title: 'Message introuvable', message: 'Ce message n\'existe pas ou ne vous appartient pas.' });
  }
  store.markRead(db, res.locals.user.id, id);
  res.render('message', { title: message.subject, folders: FOLDERS, folder: message.folder, message });
});

router.post('/mail/:id/delete', requireAuth, (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  store.moveToTrash(req.app.locals.db, res.locals.user.id, id);
  logger.info({ event: 'message_deleted', user: res.locals.user.email, message_id: id }, 'Message déplacé dans la corbeille');
  res.redirect('/inbox');
});

router.get('/compose', requireAuth, (req, res) => {
  res.render('compose', { title: 'Nouveau message', folders: FOLDERS, folder: null, error: null, form: { to: String(req.query.to || ''), subject: String(req.query.subject || ''), body: '' } });
});

router.post('/compose', requireAuth, (req, res) => {
  const form = {
    to: String(req.body.to || '').trim().toLowerCase(),
    subject: String(req.body.subject || '').trim().slice(0, 200),
    body: String(req.body.body || '').slice(0, 20000),
  };
  const render = (error, status = 400) => res.status(status).render('compose', { title: 'Nouveau message', folders: FOLDERS, folder: null, error, form });
  if (!EMAIL_RE.test(form.to)) return render('Adresse du destinataire invalide.');
  if (!form.subject) return render('Le sujet est obligatoire.');

  const result = store.deliver(req.app.locals.db, { from: res.locals.user.email, to: form.to, subject: form.subject, body: form.body });
  if (!result.ok) return render(result.error, 422);
  metrics.emailsSent.inc();
  logger.info({ event: 'message_sent', from: res.locals.user.email, to: form.to }, 'Message envoyé');
  res.redirect('/inbox?sent=1');
});

router.get('/search', requireAuth, (req, res) => {
  const query = String(req.query.q || '').slice(0, 100);
  const messages = query ? store.searchMessages(req.app.locals.db, res.locals.user.id, query, req.query.sort) : [];
  res.render('folder', { title: `Recherche : ${query}`, folder: 'search', folders: FOLDERS, messages, query, flash: null });
});

module.exports = router;

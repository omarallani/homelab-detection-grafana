'use strict';
const express = require('express');
const bcrypt = require('bcryptjs');
const store = require('../db');
const logger = require('../logger');
const metrics = require('../metrics');

const router = express.Router();
// hash factice pour garder un temps de réponse constant quand l'utilisateur n'existe pas
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);

router.get('/', (req, res) => res.redirect(req.session.userId ? '/inbox' : '/login'));

router.get('/login', (req, res) => {
  if (req.session.userId) return res.redirect('/inbox');
  res.render('login', { title: 'Connexion', error: null, email: '' });
});

router.post('/login', async (req, res, next) => {
  try {
    const db = req.app.locals.db;
    const email = String(req.body.email || '').slice(0, 254);
    const password = String(req.body.password || '').slice(0, 128);
    const user = store.findUserByEmail(db, email);

    if (user && user.locked_until && user.locked_until > Date.now()) {
      metrics.loginAttempts.inc({ result: 'locked' });
      logger.warn({ event: 'login_locked', email, ip: req.ip }, 'Connexion refusée : compte verrouillé');
      return res.status(423).render('login', { title: 'Connexion', error: 'Compte temporairement verrouillé suite à plusieurs échecs.', email });
    }

    const ok = await bcrypt.compare(password, user ? user.password_hash : DUMMY_HASH);
    if (!user || !ok) {
      if (user) store.recordLoginFailure(db, user.id);
      metrics.loginAttempts.inc({ result: 'failure' });
      logger.warn({ event: 'login_failed', email, ip: req.ip }, 'Échec de connexion');
      return res.status(401).render('login', { title: 'Connexion', error: 'Identifiants invalides.', email });
    }

    store.resetLoginFailures(db, user.id);
    // régénération de session : protection contre la fixation de session
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.userId = user.id;
      metrics.loginAttempts.inc({ result: 'success' });
      logger.info({ event: 'login_success', user: user.email, ip: req.ip }, 'Connexion réussie');
      res.redirect('/inbox');
    });
  } catch (err) {
    next(err);
  }
});

router.post('/logout', (req, res) => {
  const user = res.locals.user;
  req.session.destroy(() => {
    if (user) {
      logger.info({ event: 'logout', user: user.email }, 'Déconnexion');
    }
    res.clearCookie('sm.sid');
    res.redirect('/login');
  });
});

module.exports = router;

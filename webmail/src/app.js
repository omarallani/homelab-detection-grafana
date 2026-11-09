'use strict';
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');

const logger = require('./logger');
const metrics = require('./metrics');
const store = require('./db');
const SqliteStore = require('./session-store');
const authRoutes = require('./routes/auth');
const mailRoutes = require('./routes/mail');
const internalRoutes = require('./routes/internal');

function createApp({ db, sessionSecret, internalToken } = {}) {
  if (!sessionSecret) throw new Error('SESSION_SECRET manquant');
  const app = express();
  app.locals.db = db;
  app.locals.internalToken = internalToken;

  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, 'views'));

  // --- En-têtes de sécurité (CSP stricte, HSTS, X-Frame-Options, nosniff...)
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          formAction: ["'self'"],
          frameAncestors: ["'none'"],
          objectSrc: ["'none'"],
          // en HTTP (environnement de test) on ne force pas le passage en HTTPS
          upgradeInsecureRequests: process.env.COOKIE_SECURE === 'true' ? [] : null,
        },
      },
      crossOriginEmbedderPolicy: false,
    }),
  );
  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.use(metrics.httpMetricsMiddleware);
  app.use('/static', express.static(path.join(__dirname, 'public'), { maxAge: '1h', setHeaders: (res) => res.setHeader('Cache-Control', 'public, max-age=3600') }));

  // --- Endpoints techniques (sans session)
  app.get('/healthz', (req, res) => {
    try {
      db.prepare('SELECT 1').get();
      res.json({ status: 'ok', version: process.env.APP_VERSION || 'dev' });
    } catch (err) {
      logger.error({ err }, 'healthcheck failed');
      res.status(503).json({ status: 'error' });
    }
  });
  app.get('/metrics', async (req, res) => {
    res.set('Content-Type', metrics.register.contentType);
    res.end(await metrics.register.metrics());
  });

  app.use(express.urlencoded({ extended: false, limit: '100kb' }));
  app.use(express.json({ limit: '100kb' }));
  app.use('/internal', internalRoutes);

  const sessionStore = new SqliteStore(db);
  metrics.setSessionCounter(() => sessionStore.activeCount());
  app.use(
    session({
      name: 'sm.sid',
      store: sessionStore,
      secret: sessionSecret,
      resave: false,
      saveUninitialized: false,
      rolling: true,
      cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: process.env.COOKIE_SECURE === 'true',
        maxAge: 30 * 60 * 1000,
      },
    }),
  );

  // --- Protection CSRF (synchronizer token stocké en session)
  app.use((req, res, next) => {
    if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    res.locals.csrfToken = req.session.csrfToken;
    if (req.method === 'POST') {
      const sent = Buffer.from(String(req.body?._csrf || ''));
      const expected = Buffer.from(req.session.csrfToken);
      if (sent.length !== expected.length || !crypto.timingSafeEqual(sent, expected)) {
        metrics.securityEvents.inc({ type: 'csrf_rejected' });
        logger.warn({ event: 'csrf_rejected', ip: req.ip, path: req.path }, 'Jeton CSRF invalide');
        return res.status(403).render('error', { title: 'Requête refusée', message: 'Jeton de sécurité invalide ou expiré. Rechargez la page.', user: null });
      }
    }
    next();
  });

  // --- Utilisateur courant
  app.use((req, res, next) => {
    res.locals.user = null;
    if (req.session.userId) {
      const user = store.findUserById(db, req.session.userId);
      if (user) {
        res.locals.user = user;
        res.locals.unread = store.countUnread(db, user.id);
      }
    }
    next();
  });

  // Limitation des tentatives de connexion par couple (IP, compte) :
  // freine la force brute / credential stuffing sans pénaliser plusieurs
  // utilisateurs légitimes derrière la même adresse IP (NAT d'entreprise).
  const loginLimiter = rateLimit({
    windowMs: 60 * 1000,
    limit: Number(process.env.LOGIN_RATE_LIMIT || 10),
    keyGenerator: (req) => `${ipKeyGenerator(req.ip)}|${String(req.body?.email || '').toLowerCase().slice(0, 254)}`,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler: (req, res) => {
      metrics.securityEvents.inc({ type: 'rate_limited' });
      logger.warn({ event: 'rate_limited', ip: req.ip }, 'Trop de tentatives de connexion');
      res.status(429).render('login', { title: 'Connexion', error: 'Trop de tentatives. Réessayez dans une minute.', email: '' });
    },
  });
  app.use('/login', (req, res, next) => (req.method === 'POST' ? loginLimiter(req, res, next) : next()));

  app.use(authRoutes);
  app.use(mailRoutes);

  app.use((req, res) => res.status(404).render('error', { title: 'Page introuvable', message: 'La page demandée n\'existe pas.' }));

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    logger.error({ err: { message: err.message, stack: err.stack }, path: req.path }, 'Erreur non gérée');
    // aucun détail technique renvoyé au client
    res.status(500).render('error', { title: 'Erreur interne', message: 'Une erreur est survenue. L\'incident a été journalisé.' });
  });

  return app;
}

module.exports = { createApp };

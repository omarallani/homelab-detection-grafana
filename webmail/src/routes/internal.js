'use strict';
// API interne utilisée par le service "notifier" pour déposer les alertes
// (Alertmanager, security gate) dans la boîte secops@securemail.local.
// Authentification par jeton Bearer, comparaison en temps constant.
const crypto = require('crypto');
const express = require('express');
const store = require('../db');
const logger = require('../logger');

const router = express.Router();

function checkToken(req, res, next) {
  const expected = req.app.locals.internalToken;
  const header = String(req.get('authorization') || '');
  const given = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!expected || given.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected))) {
    logger.warn({ event: 'internal_api_unauthorized', ip: req.ip }, 'Appel API interne refusé');
    return res.status(401).json({ error: 'unauthorized' });
  }
  next();
}

router.post('/deliver', checkToken, (req, res) => {
  const { to, subject, body, from } = req.body || {};
  if (typeof to !== 'string' || typeof subject !== 'string' || typeof body !== 'string') {
    return res.status(400).json({ error: 'to, subject et body sont obligatoires' });
  }
  const result = store.deliver(req.app.locals.db, {
    from: typeof from === 'string' ? from : 'alerting@securemail.local',
    to,
    subject: subject.slice(0, 200),
    body: body.slice(0, 20000),
  });
  if (!result.ok) return res.status(422).json({ error: result.error });
  res.status(201).json({ status: 'delivered' });
});

module.exports = router;

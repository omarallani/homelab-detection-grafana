'use strict';
// Métriques applicatives exposées sur /metrics (format Prometheus).
const client = require('prom-client');

const register = new client.Registry();
register.setDefaultLabels({ app: 'securemail' });
// CPU, mémoire (RSS/heap), event loop lag, GC, descripteurs de fichiers...
client.collectDefaultMetrics({ register });

const httpDuration = new client.Histogram({
  name: 'http_request_duration_seconds',
  help: 'Durée des requêtes HTTP (secondes)',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5],
  registers: [register],
});

const httpRequests = new client.Counter({
  name: 'http_requests_total',
  help: 'Nombre total de requêtes HTTP',
  labelNames: ['method', 'route', 'status_code'],
  registers: [register],
});

const loginAttempts = new client.Counter({
  name: 'webmail_login_attempts_total',
  help: 'Tentatives de connexion par résultat',
  labelNames: ['result'], // success | failure | locked
  registers: [register],
});

const emailsSent = new client.Counter({
  name: 'webmail_emails_sent_total',
  help: 'Nombre de messages envoyés',
  registers: [register],
});

const securityEvents = new client.Counter({
  name: 'webmail_security_events_total',
  help: 'Événements de sécurité détectés par l\'application',
  labelNames: ['type'], // csrf_rejected | rate_limited | forbidden_access
  registers: [register],
});

let sessionCounter = null;
const activeSessions = new client.Gauge({
  name: 'webmail_active_sessions',
  help: 'Sessions actives (non expirées) dans le store',
  registers: [register],
  collect() {
    if (sessionCounter) this.set(sessionCounter());
  },
});
function setSessionCounter(fn) {
  sessionCounter = fn;
}

function httpMetricsMiddleware(req, res, next) {
  if (req.path === '/metrics') return next();
  const end = httpDuration.startTimer();
  res.on('finish', () => {
    // route "normalisée" (/mail/:id) pour éviter l'explosion de cardinalité
    const route = req.route ? req.baseUrl + (Array.isArray(req.route.path) ? req.path.replace(/\/+$/, '') || '/' : req.route.path) : (res.statusCode === 404 ? 'not_found' : req.path.startsWith('/static') ? '/static' : 'other');
    const labels = { method: req.method, route, status_code: String(res.statusCode) };
    end(labels);
    httpRequests.inc(labels);
  });
  next();
}

module.exports = {
  register,
  httpMetricsMiddleware,
  loginAttempts,
  emailsSent,
  securityEvents,
  activeSessions,
  setSessionCounter,
};

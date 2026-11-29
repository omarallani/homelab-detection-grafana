// Test de charge k6 : parcours utilisateur réaliste sur le Webmail.
//   k6 run -o experimental-prometheus-rw loadtest/webmail-load.js
// Variables : BASE_URL (défaut http://localhost:8080), K6_PROMETHEUS_RW_SERVER_URL
import http from 'k6/http';
import { check, group, sleep } from 'k6';
import { Trend, Rate } from 'k6/metrics';

const BASE = __ENV.BASE_URL || 'http://localhost:8080';
// Comptes dédiés créés dans l'environnement de test (SEED_LOAD_USERS)
const NB_USERS = Number(__ENV.LOAD_USERS || 50);
const PASSWORD = __ENV.LOAD_PASSWORD || 'LoadTest#2026';
const USERS = Array.from({ length: NB_USERS }, (_, i) => ({ email: `loadtest${String(i + 1).padStart(2, '0')}@securemail.local`, password: PASSWORD }));
const SEARCH_TERMS = ['projet', 'facture', 'rapport', 'grafana', 'réunion', 'mot de passe'];

const loginDuration = new Trend('webmail_login_duration', true);
const businessErrors = new Rate('webmail_business_errors');

export const options = {
  scenarios: {
    montee_en_charge: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: __ENV.RAMP || '30s', target: Number(__ENV.VUS || 40) }, // montée
        { duration: __ENV.HOLD || '2m', target: Number(__ENV.VUS || 40) }, // plateau
        { duration: '20s', target: 0 }, // descente
      ],
      gracefulRampDown: '10s',
    },
  },
  // Critères d'acceptation (SLO) : le test échoue si non respectés
  thresholds: {
    http_req_failed: ['rate<0.02'],
    http_req_duration: ['p(95)<800'],
    webmail_business_errors: ['rate<0.05'],
  },
  summaryTrendStats: ['avg', 'p(90)', 'p(95)', 'p(99)', 'max'],
  // conserver les cookies (session) d'une itération à l'autre, comme un vrai navigateur
  noCookiesReset: true,
};

function csrf(res) {
  const m = res.body && res.body.match(/name="_csrf" value="([a-f0-9]+)"/);
  return m ? m[1] : '';
}

function login(user) {
  const page = http.get(`${BASE}/login`, { tags: { name: 'GET /login' } });
  const res = http.post(`${BASE}/login`, { email: user.email, password: user.password, _csrf: csrf(page) }, { tags: { name: 'POST /login' } });
  loginDuration.add(res.timings.duration);
  const ok = check(res, { 'connexion réussie': (r) => r.status === 200 && r.url.endsWith('/inbox') });
  businessErrors.add(!ok);
  return ok;
}

// État propre à chaque utilisateur virtuel (chaque VU a son propre contexte JS)
let authenticated = false;

export default function () {
  const user = USERS[__VU % USERS.length];
  const other = USERS[(__VU + 1) % USERS.length];
  if (!authenticated) {
    authenticated = login(user);
    if (!authenticated) {
      sleep(5); // pas de rafale de reconnexions en cas d'échec
      return;
    }
  }

  let inbox;
  group('consulter la boîte de réception', () => {
    inbox = http.get(`${BASE}/inbox`, { tags: { name: 'GET /inbox' } });
    if (inbox.url.endsWith('/login')) authenticated = false; // session expirée
    businessErrors.add(!check(inbox, { 'boîte affichée': (r) => r.status === 200 && r.body.includes('mail-list') }));
  });
  if (!authenticated) return;
  sleep(Math.random() * 2 + 0.5);

  group('lire un message', () => {
    const ids = [...inbox.body.matchAll(/href="\/mail\/(\d+)"/g)].map((m) => m[1]);
    if (ids.length) {
      const res = http.get(`${BASE}/mail/${ids[Math.floor(Math.random() * Math.min(ids.length, 10))]}`, { tags: { name: 'GET /mail/:id' } });
      businessErrors.add(!check(res, { 'message lu': (r) => r.status === 200 }));
    }
  });
  sleep(Math.random() * 2 + 0.5);

  group('rechercher', () => {
    const term = SEARCH_TERMS[Math.floor(Math.random() * SEARCH_TERMS.length)];
    const res = http.get(`${BASE}/search?q=${encodeURIComponent(term)}`, { tags: { name: 'GET /search' } });
    businessErrors.add(!check(res, { 'recherche ok': (r) => r.status === 200 }));
  });
  sleep(Math.random() * 2 + 0.5);

  if (Math.random() < 0.3) {
    group('envoyer un message', () => {
      const form = http.get(`${BASE}/compose`, { tags: { name: 'GET /compose' } });
      const res = http.post(`${BASE}/compose`, {
        to: other.email,
        subject: `Test de charge VU${__VU}-${__ITER}`,
        body: 'Message généré par le test de charge k6.',
        _csrf: csrf(form),
      }, { tags: { name: 'POST /compose' } });
      businessErrors.add(!check(res, { 'message envoyé': (r) => r.status === 200 && r.url.includes('/inbox') }));
    });
  }
  sleep(Math.random() * 1.5 + 0.5);
}

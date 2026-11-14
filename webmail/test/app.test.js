'use strict';
// Tests automatisés (exécutés dans la pipeline à chaque commit).
process.env.OTEL_SDK_DISABLED = 'true';
process.env.BCRYPT_COST = '4';
process.env.LOG_LEVEL = 'silent';

const { test, describe, before } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const store = require('../src/db');
const { createApp } = require('../src/app');

const INTERNAL_TOKEN = 'test-internal-token-0123456789abcdef';

function build() {
  const db = store.open(':memory:');
  store.seed(db);
  const app = createApp({ db, sessionSecret: 'x'.repeat(40), internalToken: INTERNAL_TOKEN });
  return { db, app };
}

function csrfFrom(html) {
  const m = html.match(/name="_csrf" value="([a-f0-9]+)"/);
  return m && m[1];
}

async function login(agent, email = 'alice@securemail.local', password = 'Alice#2026') {
  const page = await agent.get('/login');
  const token = csrfFrom(page.text);
  return agent.post('/login').type('form').send({ email, password, _csrf: token });
}

describe('Santé et observabilité', () => {
  const { app } = build();
  test('GET /healthz répond ok', async () => {
    const res = await request(app).get('/healthz');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'ok');
  });
  test('GET /metrics expose les métriques Prometheus', async () => {
    await request(app).get('/healthz');
    const res = await request(app).get('/metrics');
    assert.equal(res.status, 200);
    assert.match(res.text, /http_request_duration_seconds_bucket/);
    assert.match(res.text, /process_cpu_user_seconds_total/);
  });
});

describe('Sécurité HTTP', () => {
  const { app } = build();
  test('en-têtes de sécurité présents', async () => {
    const res = await request(app).get('/login');
    assert.match(res.headers['content-security-policy'], /default-src 'self'/);
    assert.equal(res.headers['x-frame-options'], 'SAMEORIGIN');
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-powered-by'], undefined);
  });
  test('POST sans jeton CSRF refusé (403)', async () => {
    const res = await request(app).post('/login').type('form').send({ email: 'alice@securemail.local', password: 'Alice#2026' });
    assert.equal(res.status, 403);
  });
  test('cookie de session HttpOnly + SameSite', async () => {
    const res = await request(app).get('/login');
    const cookie = res.headers['set-cookie'].join(';');
    assert.match(cookie, /HttpOnly/);
    assert.match(cookie, /SameSite=Lax/);
  });
});

describe('Authentification', () => {
  let ctx;
  before(() => { ctx = build(); });
  test('mauvais mot de passe -> 401', async () => {
    const res = await login(request.agent(ctx.app), 'alice@securemail.local', 'mauvais');
    assert.equal(res.status, 401);
  });
  test('connexion valide -> redirection vers la boîte', async () => {
    const res = await login(request.agent(ctx.app));
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/inbox');
  });
  test('verrouillage après 5 échecs', async () => {
    for (let i = 0; i < 5; i++) await login(request.agent(ctx.app), 'bob@securemail.local', 'faux');
    const res = await login(request.agent(ctx.app), 'bob@securemail.local', 'Bob#2026');
    assert.equal(res.status, 423);
  });
  test('limitation de débit sur la connexion (429)', async () => {
    let last;
    for (let i = 0; i < 11; i++) last = await login(request.agent(ctx.app), 'secops@securemail.local', 'faux');
    assert.equal(last.status, 429);
  });
  test('pages protégées sans session -> /login', async () => {
    const res = await request(ctx.app).get('/inbox');
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/login');
  });
});

describe('Messagerie', () => {
  const { app } = build();
  const agent = request.agent(app);
  before(async () => { await login(agent); });

  test('la boîte de réception liste les messages', async () => {
    const res = await agent.get('/inbox');
    assert.equal(res.status, 200);
    assert.match(res.text, /Réunion projet DevSecOps/);
  });
  test('envoi d\'un message', async () => {
    const page = await agent.get('/compose');
    const res = await agent.post('/compose').type('form').send({ to: 'bob@securemail.local', subject: 'Test CI', body: 'Bonjour', _csrf: csrfFrom(page.text) });
    assert.equal(res.status, 302);
    const sent = await agent.get('/sent');
    assert.match(sent.text, /Test CI/);
  });
  test('le contenu est échappé (pas de XSS stockée)', async () => {
    const page = await agent.get('/compose');
    await agent.post('/compose').type('form').send({ to: 'alice@securemail.local', subject: '<script>alert(1)</script>', body: 'x', _csrf: csrfFrom(page.text) });
    const inbox = await agent.get('/inbox');
    assert.doesNotMatch(inbox.text, /<script>alert\(1\)<\/script>/);
    assert.match(inbox.text, /&lt;script&gt;/);
  });
  test('recherche fonctionnelle', async () => {
    const res = await agent.get('/search').query({ q: 'facture' });
    assert.match(res.text, /Facture hébergement/);
  });
  test('recherche résistante à l\'injection SQL', async () => {
    const res = await agent.get('/search').query({ q: "' OR '1'='1" });
    assert.equal(res.status, 200);
    assert.match(res.text, /Aucun message/);
  });
  test('impossible de lire le message d\'un autre utilisateur (IDOR)', async () => {
    // le message 1 appartient à alice (inbox) ; on se connecte en tant que bob
    const bob = request.agent(app);
    await login(bob, 'bob@securemail.local', 'Bob#2026');
    const res = await bob.get('/mail/1');
    assert.equal(res.status, 404);
  });
});

describe('API interne (notifications)', () => {
  const { app } = build();
  test('refus sans jeton', async () => {
    const res = await request(app).post('/internal/deliver').send({ to: 'secops@securemail.local', subject: 's', body: 'b' });
    assert.equal(res.status, 401);
  });
  test('dépôt avec jeton valide', async () => {
    const res = await request(app).post('/internal/deliver').set('Authorization', `Bearer ${INTERNAL_TOKEN}`).send({ to: 'secops@securemail.local', subject: 'Alerte', body: 'b' });
    assert.equal(res.status, 201);
  });
});

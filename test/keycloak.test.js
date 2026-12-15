import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer, request } from 'node:http';
import { after, before, test } from 'node:test';
import express from 'express';
import session from 'express-session';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createKeycloak, defaultLinkUser, importUsers } from '../src/index.js';

// --- a fake Keycloak, answering through a custom fetch --------------------------------
const ISSUER = 'http://kc.test/realms/demo';
const { publicKey, privateKey } = await generateKeyPair('RS256');
const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
const metadata = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/protocol/openid-connect/auth`,
  token_endpoint: `${ISSUER}/protocol/openid-connect/token`,
  jwks_uri: `${ISSUER}/protocol/openid-connect/certs`,
  end_session_endpoint: `${ISSUER}/protocol/openid-connect/logout`,
};
const sign = (claims) => new SignJWT({
  sub: 'kc-alice', email: 'alice@example.com', email_verified: true, name: 'Alice Admin', ...claims,
}).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(ISSUER).setIssuedAt().setExpirationTime('5m').sign(privateKey);

let lastTokenRequest;
const fakeFetch = async (url, options = {}) => {
  if (String(url) === metadata.jwks_uri) return Response.json({ keys: [jwk] });
  if (String(url) === metadata.token_endpoint) {
    lastTokenRequest = new URLSearchParams(String(options.body));
    return Response.json({ access_token: 'at', token_type: 'Bearer', id_token: await sign({ aud: 'node-example' }) });
  }
  return new Response('not found', { status: 404 });
};

// --- the app's own users ---------------------------------------------------------------
let users;
const repo = {
  findBySub: (sub) => users.find((u) => u.keycloakId === sub) ?? null,
  findByEmail: (email) => users.find((u) => u.email === email) ?? null,
  create: (fields) => { const u = { id: users.length + 1, ...fields }; users.push(u); return u; },
  update: (user, fields) => Object.assign(user, fields),
};

let server; let base;
before(async () => {
  server = createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  const keycloak = await createKeycloak({
    issuer: ISSUER, clientId: 'node-example', clientSecret: 'secret', appUrl: base,
    linkUser: defaultLinkUser(repo), home: '/dashboard', serverMetadata: metadata, fetch: fakeFetch,
  });
  const app = express();
  app.use(session({ secret: 'test', resave: false, saveUninitialized: false }));
  app.use(keycloak.router);
  app.get('/dashboard', keycloak.requireAuth(), (req, res) => res.json(req.user));
  app.get('/api/me', keycloak.requireBearer(), (req, res) => res.json(req.user));
  server.on('request', app);
});
after(() => server.close());

const resetUsers = () => { users = [{ id: 1, name: 'Old Name', email: 'alice@example.com', keycloakId: null }]; };

/** A tiny browser: keeps the session cookie, doesn't follow redirects. */
function browser() {
  let cookie = '';
  return async (path, init = {}) => {
    const res = await fetch(new URL(path, base), { redirect: 'manual', ...init, headers: { cookie, ...init.headers } });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return res;
  };
}

test('a guest is sent to Keycloak, signs in, and lands where they were going', async () => {
  resetUsers();
  const go = browser();

  assert.equal((await go('/dashboard')).headers.get('location'), '/auth/keycloak/redirect');

  const login = new URL((await go('/auth/keycloak/redirect')).headers.get('location'));
  assert.equal(login.origin + login.pathname, metadata.authorization_endpoint);
  assert.equal(login.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(login.searchParams.get('redirect_uri'), `${base}/auth/keycloak/callback`);

  const back = await go(`/auth/keycloak/callback?code=c1&state=${login.searchParams.get('state')}`);
  assert.equal(back.headers.get('location'), '/dashboard');
  const verifier = lastTokenRequest.get('code_verifier');
  assert.equal(createHash('sha256').update(verifier).digest('base64url'), login.searchParams.get('code_challenge'));

  const me = await (await go('/dashboard')).json();
  assert.deepEqual(me, { id: 1, name: 'Alice Admin', email: 'alice@example.com', keycloakId: 'kc-alice' });
  assert.equal(users.length, 1, 'the existing user was linked, not duplicated');
});

test('a callback with a stale state starts the login again', async () => {
  const go = browser();
  await go('/auth/keycloak/redirect');

  assert.equal((await go('/auth/keycloak/callback?code=c1&state=old')).headers.get('location'), '/auth/keycloak/redirect');
});

test('a login started on another host moves to the app URL', async () => {
  // fetch() won't send a custom Host header; http.request does.
  const location = await new Promise((resolve, reject) => {
    request(`${base}/auth/keycloak/redirect`, { headers: { host: `localhost:${server.address().port}` } }, (res) => {
      res.resume();
      resolve(res.headers.location);
    }).on('error', reject).end();
  });

  assert.equal(location, `${base}/auth/keycloak/redirect`);
});

test('logout ends the Keycloak session with the id_token', async () => {
  resetUsers();
  const go = browser();
  const login = new URL((await go('/auth/keycloak/redirect')).headers.get('location'));
  await go(`/auth/keycloak/callback?code=c1&state=${login.searchParams.get('state')}`);

  const out = new URL((await go('/auth/keycloak/logout', { method: 'POST' })).headers.get('location'));

  assert.equal(out.origin + out.pathname, metadata.end_session_endpoint);
  assert.ok(out.searchParams.get('id_token_hint'));
  assert.equal(out.searchParams.get('post_logout_redirect_uri'), `${base}/`);
  assert.equal((await go('/dashboard')).status, 302);
});

test('mobile bearer tokens: right audience links the user, others are refused', async () => {
  resetUsers();
  const call = (token) => fetch(`${base}/api/me`, token ? { headers: { authorization: `Bearer ${token}` } } : {});

  const ok = await call(await sign({ aud: ['deron-api', 'account'], azp: 'mobile-app' }));
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).keycloakId, 'kc-alice');

  assert.equal((await call()).status, 401);
  assert.equal((await call(await sign({ aud: 'account' }))).status, 401);
  assert.equal((await call(await sign({ aud: 'deron-api', email_verified: false }))).status, 403);
});

test('linking refuses an unverified email and creates unknown users', async () => {
  resetUsers();
  const link = defaultLinkUser(repo);

  await assert.rejects(link({ sub: 'kc-x', email: 'alice@example.com', email_verified: false }), { code: 'UNVERIFIED_EMAIL' });
  const dave = await link({ sub: 'kc-dave', email: 'dave@example.com', email_verified: true, preferred_username: 'dave' });
  assert.deepEqual(dave, { id: 2, keycloakId: 'kc-dave', name: 'dave', email: 'dave@example.com' });
});

test('importUsers follows the migration rule and carries Node bcrypt hashes as they are', async () => {
  const march = Date.UTC(2026, 2, 1);
  const sent = [];
  const keycloak = async (url, init = {}) => {
    const u = String(url);
    sent.push([init.method ?? 'GET', u, init.body]);
    if (u.endsWith('/realms/master/protocol/openid-connect/token')) return Response.json({ access_token: 'admin' });
    if (u.includes('users?email=new%40')) return Response.json([]);
    if (u.includes('users?email=changed%40')) return Response.json([{ id: 'u-changed' }]);
    if (u.includes('users?email=there%40')) return Response.json([{ id: 'u-there' }]);
    if (u.endsWith('/users/u-changed/credentials')) return Response.json([{ type: 'password', createdDate: march - 1000 }]);
    if (u.endsWith('/users/u-there/credentials')) return Response.json([{ type: 'password', createdDate: march + 1000 }]);
    return new Response(null, { status: 201 });
  };
  const hash = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
  const options = { baseUrl: 'http://kc.test', realm: 'demo', adminUsername: 'admin', adminPassword: 'admin', fetch: keycloak };
  const appUsers = [
    { email: 'new@example.com', name: 'New Person', passwordHash: hash, emailVerified: true, updatedAt: '2026-03-01 00:00:00' },
    { email: 'changed@example.com', passwordHash: hash, updatedAt: '2026-03-01 00:00:00' },
    { email: 'there@example.com', passwordHash: hash, updatedAt: new Date(march) },
    { email: 'linked@example.com', passwordHash: hash, keycloakId: 'kc-linked' },
    { email: 'argon@example.com', passwordHash: '$argon2id$v=19$m=65536,t=4,p=1$abc$def' },
  ];

  assert.deepEqual(await importUsers(appUsers, options), [
    ['new@example.com', 'created in Keycloak with this password'],
    ['changed@example.com', 'Keycloak password replaced with this one'],
    ['there@example.com', 'kept Keycloak password (it is newer)'],
    ['linked@example.com', 'skipped: already signs in through Keycloak'],
    ['argon@example.com', 'skipped: no bcrypt password'],
  ]);

  const created = JSON.parse(sent.find(([m, u]) => m === 'POST' && u.endsWith('/admin/realms/demo/users'))[2]);
  assert.deepEqual([created.firstName, created.lastName, created.emailVerified], ['New', 'Person', true]);
  assert.equal(JSON.parse(created.credentials[0].secretData).value, hash);
  assert.deepEqual(JSON.parse(created.credentials[0].credentialData), { algorithm: 'bcrypt', hashIterations: 10 });
  const replaced = JSON.parse(sent.find(([m]) => m === 'PUT')[2]);
  assert.equal(replaced.credentials[0].createdDate, march);

  sent.length = 0;
  await importUsers(appUsers, { ...options, dryRun: true });
  assert.deepEqual(sent.filter(([m]) => m !== 'GET').map(([m]) => m), ['POST'], 'dry run: only the admin login POSTs');
});

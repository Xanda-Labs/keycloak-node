// A tiny Express app signing in through Keycloak with @deron/keycloak-node.
//   npm install && KC_PORT=8080 npm start     →  http://node.localhost:8003/dashboard
// GET /api/me takes a Keycloak access token: the Expo example calls it.
import { createKeycloak, defaultLinkUser } from '@deron/keycloak-node';
import express from 'express';
import session from 'express-session';
import { publicUser, repo } from './users.js';

const port = 8003;
const link = defaultLinkUser(repo);

const keycloak = await createKeycloak({
  issuer: `http://localhost:${process.env.KC_PORT ?? 8080}/realms/demo`,
  clientId: 'node-example',
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET ?? 'node-example-dev-secret', // local demo value
  appUrl: `http://node.localhost:${port}`,
  linkUser: async (claims) => publicUser(await link(claims)),
  home: '/dashboard',
});

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET ?? 'node-example-session', resave: false, saveUninitialized: false }));

// Bearer tokens carry no cookies, so any origin may call the API (e.g. Expo on the web).
app.use('/api', (req, res, next) => {
  res.set({ 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Authorization' });
  req.method === 'OPTIONS' ? res.sendStatus(204) : next();
});

app.use(keycloak.router);

app.get('/', (req, res) => res.send('<h1>Node example</h1><p><a href="/dashboard">Dashboard</a></p>'));

app.get('/dashboard', keycloak.requireAuth(), (req, res) => {
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
  res.send(`<h1>Node example</h1>
    <p>Signed in as <strong>${esc(req.user.name)}</strong> (${esc(req.user.email)})</p>
    <p>Local user #${req.user.id}, keycloak_id ${esc(req.user.keycloakId)}</p>
    <form method="post" action="/auth/keycloak/logout"><button>Log out</button></form>`);
});

app.get('/api/me', keycloak.requireBearer(), (req, res) => res.json(req.user));

app.listen(port, () => console.log(`Node example on http://node.localhost:${port}`));

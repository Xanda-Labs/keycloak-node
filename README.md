# @deron/keycloak-node

This package moves a Node.js (Express) app's logins to Keycloak single sign-on. It implements the [shared migration contract](../README.md#what-every-package-does) with `openid-client` (login) and `jose` (bearer tokens).

```sh
npm install @deron/keycloak-node express express-session   # locally: "file:../packages/keycloak-node"
```

```js
import { createKeycloak, defaultLinkUser } from '@deron/keycloak-node';

const keycloak = await createKeycloak({
  issuer: 'http://localhost:8080/realms/demo',
  clientId: 'my-app',
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET,
  appUrl: 'http://my-app.localhost:3000',
  // The linking rule over your own user store. Return what the session should hold.
  linkUser: defaultLinkUser({
    findBySub: (sub) => db.users.findOne({ keycloakId: sub }),
    findByEmail: (email) => db.users.findOne({ email }),
    create: (fields) => db.users.insert({ ...fields, password: null }),
    update: (user, fields) => db.users.update(user.id, fields),
  }),
  sessionKey: 'user', // the req.session key your app already checks
});

app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(keycloak.router);   // GET /auth/keycloak/redirect, /callback; POST /auth/keycloak/logout
app.get('/dashboard', keycloak.requireAuth(), (req, res) => res.send(req.user.name));
app.get('/api/me', keycloak.requireBearer(), (req, res) => res.json(req.user)); // mobile apps
```

## Import users

Use `importUsers(users, options)` from code, or the CLI with a JSON export from any app:

```sh
KEYCLOAK_BASE_URL=http://localhost:8080 KEYCLOAK_ADMIN_PASSWORD=... \
  npx keycloak-import-users --users users.json --dry-run
```

`users.json` is `[{ "email", "name", "passwordHash", "emailVerified", "updatedAt", "keycloakId" }]`. Hashes from `bcrypt` and `bcryptjs` (`$2b$`) are carried over as they are; any other algorithm is skipped.

## Example and tests

```sh
cd example && npm install
KC_PORT=8080 npm run import-users -- --dry-run
KC_PORT=8080 npm start        # http://node.localhost:8003/dashboard; /api/me takes a bearer token
npm test                      # in this folder; Keycloak faked
```

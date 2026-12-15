import { Router } from 'express';
import { createRemoteJWKSet, customFetch as joseFetch, jwtVerify } from 'jose';
import * as oidc from 'openid-client';

export { defaultLinkUser, UnverifiedEmailError } from './linkUser.js';
export { importUsers } from './importUsers.js';

/**
 * Keycloak sign-in for an Express app.
 *
 *   const keycloak = await createKeycloak({ issuer, clientId, clientSecret, appUrl, linkUser });
 *   app.use(session({ ... }));
 *   app.use(keycloak.router);                       // GET /auth/keycloak/redirect, /callback, POST /logout
 *   app.get('/dashboard', keycloak.requireAuth(), (req, res) => res.send(req.user.name));
 *   app.get('/api/me', keycloak.requireBearer(), (req, res) => res.json(req.user));
 *
 * @param {object} options
 * @param {string} options.issuer        realm URL, e.g. http://localhost:8080/realms/demo
 * @param {string} options.clientId
 * @param {string} [options.clientSecret]
 * @param {string} options.appUrl        the app's own URL; Keycloak redirects back to it
 * @param {(claims: object) => Promise<object>} options.linkUser  find or create the app user (see defaultLinkUser)
 * @param {string} [options.home='/']    where to land after login
 * @param {string} [options.sessionKey='user']  req.session key for the signed-in user, the one the app already checks
 * @param {string} [options.apiAudience='deron-api']  bearer tokens must be meant for this audience
 * @param {object} [options.serverMetadata]  skip discovery (tests)
 * @param {typeof fetch} [options.fetch]     custom fetch (tests)
 */
export async function createKeycloak(options) {
  const {
    issuer, clientId, clientSecret, linkUser,
    home = '/', sessionKey = 'user', apiAudience = 'deron-api',
  } = options;
  const appUrl = options.appUrl.replace(/\/$/, '');
  const redirectUri = `${appUrl}/auth/keycloak/callback`;
  const insecure = new URL(issuer).protocol === 'http:'; // local Keycloak without TLS
  const withFetch = options.fetch ? { [oidc.customFetch]: options.fetch } : {};

  const config = options.serverMetadata
    ? new oidc.Configuration(options.serverMetadata, clientId, clientSecret)
    : await oidc.discovery(new URL(issuer), clientId, clientSecret, undefined, {
      execute: insecure ? [oidc.allowInsecureRequests] : [],
      ...withFetch,
    });
  if (insecure && options.serverMetadata) oidc.allowInsecureRequests(config);
  if (options.fetch) config[oidc.customFetch] = options.fetch;

  const jwks = createRemoteJWKSet(new URL(config.serverMetadata().jwks_uri),
    options.fetch ? { [joseFetch]: options.fetch } : {});

  const router = Router();

  router.get('/auth/keycloak/redirect', async (req, res) => {
    // Keycloak returns to appUrl, and the state lives in that host's session cookie,
    // so a login started on another host (e.g. 127.0.0.1) restarts there.
    if (`${req.protocol}://${req.get('host')}` !== appUrl) {
      return res.redirect(`${appUrl}/auth/keycloak/redirect`);
    }
    const verifier = oidc.randomPKCECodeVerifier();
    const state = oidc.randomState();
    req.session.keycloakOauth = { state, verifier };
    res.redirect(oidc.buildAuthorizationUrl(config, {
      redirect_uri: redirectUri,
      scope: 'openid profile email',
      code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
      state,
    }).href);
  });

  router.get('/auth/keycloak/callback', async (req, res, next) => {
    const pending = req.session.keycloakOauth;
    delete req.session.keycloakOauth;

    // e.g. an email link opened in another browser: start over; Keycloak's session signs the user straight in.
    if (!pending || req.query.state !== pending.state) {
      return res.redirect('/auth/keycloak/redirect');
    }

    try {
      const tokens = await oidc.authorizationCodeGrant(config, new URL(req.originalUrl, appUrl), {
        pkceCodeVerifier: pending.verifier,
        expectedState: pending.state,
      });
      const user = await linkUser(tokens.claims());
      const intended = req.session.keycloakIntended;

      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session[sessionKey] = user;
        req.session.keycloakIdToken = tokens.id_token;
        res.redirect(intended || home);
      });
    } catch (err) {
      if (err.code === 'UNVERIFIED_EMAIL') return res.status(403).send(err.message);
      next(err);
    }
  });

  router.post('/auth/keycloak/logout', (req, res, next) => {
    const idToken = req.session.keycloakIdToken;
    req.session.destroy((err) => {
      if (err) return next(err);
      // post_logout_redirect_uri must be allowed for the client in Keycloak.
      res.redirect(oidc.buildEndSessionUrl(config, {
        client_id: clientId,
        post_logout_redirect_uri: `${appUrl}/`,
        ...(idToken ? { id_token_hint: idToken } : {}),
      }).href);
    });
  });

  /** Pages that need a signed-in user: guests go to Keycloak and come back here. */
  function requireAuth() {
    return (req, res, next) => {
      if (req.session?.[sessionKey]) {
        req.user = req.session[sessionKey];
        return next();
      }
      if (req.method === 'GET') req.session.keycloakIntended = req.originalUrl;
      res.redirect('/auth/keycloak/redirect');
    };
  }

  /** API routes that mobile apps call with a Keycloak access token. */
  function requireBearer() {
    return async (req, res, next) => {
      const token = /^Bearer\s+(\S+)$/i.exec(req.get('authorization') || '')?.[1];
      const deny = (status, message) => res.status(status)
        .set('WWW-Authenticate', 'Bearer realm="keycloak"').json({ message });

      if (!token) return deny(401, 'A Keycloak access token is required.');

      let claims;
      try {
        ({ payload: claims } = await jwtVerify(token, jwks, { issuer: config.serverMetadata().issuer, audience: apiAudience }));
      } catch (err) {
        return deny(401, `Invalid token: ${err.message}`);
      }

      try {
        req.user = await linkUser(claims);
        req.keycloakClaims = claims;
        next();
      } catch (err) {
        if (err.code === 'UNVERIFIED_EMAIL') return deny(403, err.message);
        next(err);
      }
    };
  }

  return { router, requireAuth, requireBearer, config };
}

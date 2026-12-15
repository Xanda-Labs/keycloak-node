/**
 * Copy an app's users into Keycloak with their existing bcrypt hashes, so people keep
 * their passwords after the move. Keycloak checks the hashes with the "bcrypt" provider in
 * keycloak/providers ($2a$, $2b$ and $2y$), and re-hashes each one at the next sign-in.
 * Same rule as deron/keycloak-php's UserImporter:
 *
 *   - already linked (keycloakId set)          → skipped: Keycloak owns the password now
 *   - not in Keycloak                          → created, with name, email, verified flag and hash
 *   - in Keycloak, app record changed later    → Keycloak's password replaced with the app's hash
 *   - in Keycloak, Keycloak's password is newer → kept
 *
 * @param {Array<{email: string, name?: string, passwordHash?: string, emailVerified?: boolean,
 *   updatedAt?: Date|string|number, keycloakId?: string|null}>} users
 * @param {object} options
 * @param {string} options.baseUrl   Keycloak, e.g. http://localhost:8080
 * @param {string} options.realm
 * @param {string} [options.adminClientId]   service account with manage-users (recommended)...
 * @param {string} [options.adminClientSecret]
 * @param {string} [options.adminUsername]   ...or a master-realm admin user
 * @param {string} [options.adminPassword]
 * @param {boolean} [options.dryRun]
 * @param {typeof fetch} [options.fetch]
 * @returns {Promise<Array<[string, string]>>} [email, what happened] per user
 */
export async function importUsers(users, options) {
  const { realm, dryRun = false, fetch: http = fetch } = options;
  const base = options.baseUrl.replace(/\/$/, '');
  const admin = `${base}/admin/realms/${realm}`;
  let token;

  const call = async (method, path, body) => {
    token ??= await adminToken(http, base, realm, options);
    const res = await http(`${admin}/${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw new Error(`Keycloak ${method} ${path}: ${res.status} ${await res.text()}`);
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  };

  const rows = [];
  for (const user of users) {
    rows.push([user.email, await importUser(user)]);
  }
  return rows;

  async function importUser(user) {
    if (user.keycloakId) return 'skipped: already signs in through Keycloak';

    const hash = user.passwordHash ?? '';
    const cost = /^\$2[abxy]\$(\d\d)\$/.exec(hash)?.[1];
    if (!cost) return 'skipped: no bcrypt password';

    const changedAt = user.updatedAt == null ? Date.now() : new Date(utc(user.updatedAt)).getTime();
    const credential = {
      type: 'password',
      createdDate: changedAt,
      credentialData: JSON.stringify({ algorithm: 'bcrypt', hashIterations: Number(cost) }),
      secretData: JSON.stringify({ value: hash, salt: '' }),
    };

    const [existing] = await call('GET', `users?email=${encodeURIComponent(user.email)}&exact=true`);

    if (!existing) {
      const [firstName, lastName = ''] = (user.name ?? '').trim().split(/ (.*)/s);
      if (!dryRun) {
        await call('POST', 'users', {
          username: user.email.toLowerCase(),
          email: user.email,
          firstName,
          lastName,
          enabled: true,
          emailVerified: Boolean(user.emailVerified),
          credentials: [credential],
        });
      }
      return 'created in Keycloak with this password';
    }

    const keycloakPassword = (await call('GET', `users/${existing.id}/credentials`)).find((c) => c.type === 'password');
    if (keycloakPassword && (keycloakPassword.createdDate ?? 0) >= changedAt) {
      return 'kept Keycloak password (it is newer)';
    }

    if (!dryRun) await call('PUT', `users/${existing.id}`, { credentials: [credential] });
    return 'Keycloak password replaced with this one';
  }
}

/** Dates stored without a timezone ('2026-03-01 10:00:00') are read as UTC. */
function utc(value) {
  return typeof value === 'string' && /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d)?$/.test(value)
    ? `${value.replace(' ', 'T')}Z`
    : value;
}

async function adminToken(http, base, realm, o) {
  const [url, form] = o.adminClientId
    ? [`${base}/realms/${realm}/protocol/openid-connect/token`,
      { grant_type: 'client_credentials', client_id: o.adminClientId, client_secret: o.adminClientSecret }]
    : [`${base}/realms/master/protocol/openid-connect/token`,
      { grant_type: 'password', client_id: 'admin-cli', username: o.adminUsername, password: o.adminPassword }];

  const res = await http(url, { method: 'POST', body: new URLSearchParams(form) });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || !body.access_token) throw new Error(`Keycloak admin login failed: ${res.status}`);
  return body.access_token;
}

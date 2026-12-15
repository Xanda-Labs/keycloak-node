export class UnverifiedEmailError extends Error {
  code = 'UNVERIFIED_EMAIL';

  constructor() {
    super('Your Keycloak email address is not verified.');
  }
}

/**
 * The linking rule shared by every deron Keycloak package, over the app's own user store,
 * so existing rows (and the foreign keys pointing at them) are kept:
 *
 *   1. the user whose keycloakId is the token's sub, else
 *   2. the user with the same email, only if Keycloak has verified it, else
 *   3. a new user.
 *
 * Name and email are copied from Keycloak every time: Keycloak is the source of truth.
 *
 * @param {object} repo  the app's data access, all may be async
 * @param {(sub: string) => object|null} repo.findBySub
 * @param {(email: string) => object|null} repo.findByEmail
 * @param {(fields: {keycloakId: string, name: string, email: string}) => object} repo.create  new user, with an unusable password
 * @param {(user: object, fields: {keycloakId: string, name: string, email: string}) => object} repo.update
 * @returns {(claims: object) => Promise<object>}
 */
export function defaultLinkUser(repo) {
  return async (claims) => {
    if (!claims.sub || !claims.email || claims.email_verified !== true) {
      throw new UnverifiedEmailError();
    }

    const fields = {
      keycloakId: claims.sub,
      name: claims.name || claims.preferred_username || claims.email,
      email: claims.email,
    };
    const user = (await repo.findBySub(claims.sub)) ?? (await repo.findByEmail(claims.email));

    return user ? repo.update(user, fields) : repo.create(fields);
  };
}

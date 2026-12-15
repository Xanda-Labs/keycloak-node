// The example app's own user store: a JSON file standing in for the app's database.
// Seeded with two users, the way a Node app stores them (bcryptjs, $2b$ hashes):
// Alice also exists in Keycloak; Nina only exists here, with her own password.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import bcrypt from 'bcryptjs';

const FILE = new URL('./users.db.json', import.meta.url);

const load = () => JSON.parse(readFileSync(FILE, 'utf8'));
const save = (users) => writeFileSync(FILE, `${JSON.stringify(users, null, 2)}\n`);

if (!existsSync(FILE)) {
  const now = new Date().toISOString();
  save([
    { id: 1, name: 'Alice Admin', email: 'alice@example.com', passwordHash: bcrypt.hashSync('password', 10), emailVerified: true, keycloakId: null, updatedAt: now },
    { id: 2, name: 'Nina Node', email: 'nina@example.com', passwordHash: bcrypt.hashSync('nina-node-secret', 10), emailVerified: true, keycloakId: null, updatedAt: now },
  ]);
}

export const allUsers = load;

/** The four functions defaultLinkUser needs. */
export const repo = {
  findBySub: (sub) => load().find((u) => u.keycloakId === sub) ?? null,
  findByEmail: (email) => load().find((u) => u.email === email) ?? null,
  create(fields) {
    const users = load();
    const user = { id: Math.max(0, ...users.map((u) => u.id)) + 1, ...fields, passwordHash: null, emailVerified: true, updatedAt: new Date().toISOString() };
    save([...users, user]);
    return user;
  },
  update(user, fields) {
    const users = load();
    const updated = { ...user, ...fields, updatedAt: new Date().toISOString() };
    save(users.map((u) => (u.id === user.id ? updated : u)));
    return updated;
  },
};

/** What the app shows and keeps in the session: never the password hash. */
export const publicUser = ({ passwordHash, ...user }) => user;

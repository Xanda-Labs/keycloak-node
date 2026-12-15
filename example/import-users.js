// Copy the example app's users into Keycloak with their bcrypt hashes:
//   KC_PORT=8080 npm run import-users -- --dry-run
import { importUsers } from '@deron/keycloak-node';
import { allUsers } from './users.js';

const rows = await importUsers(allUsers(), {
  baseUrl: `http://localhost:${process.env.KC_PORT ?? 8080}`,
  realm: 'demo',
  adminUsername: process.env.KEYCLOAK_ADMIN_USERNAME ?? 'admin',
  adminPassword: process.env.KEYCLOAK_ADMIN_PASSWORD ?? 'admin', // local demo value
  dryRun: process.argv.includes('--dry-run'),
});

console.table(rows.map(([user, result]) => ({ user, result })));

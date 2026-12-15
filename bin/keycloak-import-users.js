#!/usr/bin/env node
// Copy users exported from any app into Keycloak, with their bcrypt hashes:
//
//   keycloak-import-users --users users.json [--dry-run]
//
// users.json: [{ "email", "name", "passwordHash", "emailVerified", "updatedAt", "keycloakId" }, ...]
// Keycloak: KEYCLOAK_BASE_URL, KEYCLOAK_REALM, and KEYCLOAK_ADMIN_CLIENT_ID + KEYCLOAK_ADMIN_CLIENT_SECRET
// (service account with manage-users) or KEYCLOAK_ADMIN_USERNAME + KEYCLOAK_ADMIN_PASSWORD.
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { importUsers } from '../src/importUsers.js';

const { values } = parseArgs({ options: { users: { type: 'string' }, 'dry-run': { type: 'boolean' } } });
if (!values.users) {
  console.error('Usage: keycloak-import-users --users users.json [--dry-run]');
  process.exit(1);
}

const env = process.env;
const rows = await importUsers(JSON.parse(await readFile(values.users, 'utf8')), {
  baseUrl: env.KEYCLOAK_BASE_URL ?? 'http://localhost:8080',
  realm: env.KEYCLOAK_REALM ?? 'demo',
  adminClientId: env.KEYCLOAK_ADMIN_CLIENT_ID,
  adminClientSecret: env.KEYCLOAK_ADMIN_CLIENT_SECRET,
  adminUsername: env.KEYCLOAK_ADMIN_USERNAME ?? 'admin',
  adminPassword: env.KEYCLOAK_ADMIN_PASSWORD,
  dryRun: values['dry-run'],
});

console.table(rows.map(([user, result]) => ({ user, result })));

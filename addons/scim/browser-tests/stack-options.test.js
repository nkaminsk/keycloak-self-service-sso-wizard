import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { scimStackOptions } from './stack-options.js';

test('core isolation keeps the core image and root path despite an inherited /auth setting', () => {
 assert.deepEqual(scimStackOptions({ mode: 'core', database: 'postgres' }, { IDP_BROWSER_RELATIVE_PATH: '/auth', SCIM_BROWSER_CORE_IMAGE: 'core-only' }), {
  prebuiltImage: 'core-only', database: 'postgres', relativePath: '', providerFilename: 'keycloak-self-service-sso-wizard.jar',
 });
});
test('MySQL qualification keeps the MySQL image and root path despite an inherited /auth setting', () => {
 assert.deepEqual(scimStackOptions({ mode: 'addon', database: 'mysql' }, { IDP_BROWSER_RELATIVE_PATH: '/auth', SCIM_BROWSER_MYSQL_IMAGE: 'addon-mysql' }), {
  prebuiltImage: 'addon-mysql', database: 'mysql', relativePath: '', providerFilename: 'keycloak-scim-provisioning.jar',
  composeFiles: [fileURLToPath(new URL('./compose.yml', import.meta.url))],
 });
});
test('prefixed standalone and bundled projects identify the actual provider JAR', () => {
 const env = { SCIM_BROWSER_ADDON_AUTH_IMAGE: 'addon-auth', SCIM_BROWSER_BOTH_AUTH_IMAGE: 'both-auth' };
 for (const [mode, image] of [['addon', 'addon-auth'], ['both', 'both-auth']]) {
  assert.deepEqual(scimStackOptions({ mode, database: 'postgres', relativePath: '/auth' }, env), {
   prebuiltImage: image, database: 'postgres', relativePath: '/auth',
   providerFilename: mode === 'addon' ? 'keycloak-scim-provisioning.jar' : 'keycloak-self-service-sso-wizard.jar',
   composeFiles: [fileURLToPath(new URL('./compose.yml', import.meta.url))],
  });
 }
});
test('unsupported explicit core or MySQL prefix matrices fail before starting a mismatched image', () => {
 for (const metadata of [{ mode: 'core', database: 'postgres', relativePath: '/auth' }, { mode: 'addon', database: 'mysql', relativePath: '/auth' }]) {
  assert.throws(() => scimStackOptions(metadata, {}), /Unsupported SCIM browser fixture matrix/);
 }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import { checkDistributionEntries } from './check-distribution.mjs';

const resources = ['idp-setup-ui/index.html', 'idp-setup-ui/assets/current.js'];
const sources = ['example/Provider.java'];
const metadata = ['META-INF/MANIFEST.MF', 'META-INF/LICENSE',
  'META-INF/maven/us.illimite.keycloak/keycloak-self-service-sso-wizard/pom.xml',
  'META-INF/maven/us.illimite.keycloak/keycloak-self-service-sso-wizard/pom.properties'];
const entries = [...metadata, ...resources, 'example/Provider.class'];
const check = values => checkDistributionEntries(values, resources, sources);

test('accepts the current distribution inventory', () => {
  assert.deepEqual(check(entries), []);
});

test('accepts inner classes belonging to a current source file', () => {
  assert.deepEqual(check([...entries, 'example/Provider$1.class']), []);
});

test('rejects a superseded screenshot retained by incremental packaging', () => {
  assert.ok(check([...entries, 'idp-setup-ui/assets/retired.jpg']).some(message => message.includes('retired.jpg')));
});

test('rejects a class whose source was removed', () => {
  assert.ok(check([...entries, 'example/Removed.class']).some(message => message.includes('Removed.class')));
});

test('rejects a missing current resource', () => {
  assert.ok(check(entries.filter(name => name !== resources[0])).some(message => message.includes(resources[0])));
});

test('rejects other resources no longer present in source', () => {
  assert.ok(check([...entries, 'retired-configuration.json']).some(message => message.includes('retired-configuration.json')));
});

test('rejects duplicate archive entries', () => {
  assert.ok(check([...entries, resources[0]]).some(message => message.includes('Duplicate')));
});

test('rejects a missing primary class', () => {
  assert.ok(check(entries.filter(name => name !== 'example/Provider.class')).some(message => message.includes('Provider.class')));
});

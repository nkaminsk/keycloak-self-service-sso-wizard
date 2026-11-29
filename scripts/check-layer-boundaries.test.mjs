import test from 'node:test';
import assert from 'node:assert/strict';
import { checkJavaLayers, inspectRepository } from './check-layer-boundaries.mjs';

const policy = {
  persistence: {
    'domain/RecordRepository.java': { owner: 'domain/WorkflowService.java' },
  },
  nativeAdapters: {
    'domain/KeycloakRouting.java': { owner: 'domain/WorkflowService.java' },
  },
  entities: ['domain/RecordEntity.java'],
};
const fixture = () => ({
  'rest/RecordResource.java': 'class RecordResource { WorkflowService workflow; }',
  'controller/RequestReader.java': 'package fixture.controller; public class RequestReader {}',
  'domain/WorkflowService.java': 'class WorkflowService { RecordRepository records; KeycloakRouting routing; }',
  'domain/RecordRepository.java': 'import jakarta.persistence.EntityManager; class RecordRepository { EntityManager em; }',
  'domain/KeycloakRouting.java': 'import org.keycloak.models.KeycloakSession; class KeycloakRouting {}',
  'domain/RecordEntity.java': 'import jakarta.persistence.*; @Entity class RecordEntity { @Id String id; }',
  'model/Record.java': 'class Record { String id; }',
});

test('accepts controller/service/storage direction and declared native ownership', () => {
  assert.deepEqual(checkJavaLayers(fixture(), policy), []);
});
for (const file of ['rest/RecordResource.java', 'domain/WorkflowService.java', 'model/Record.java']) {
  test(`rejects raw JPA in ${file}`, () => {
    const sources = fixture(); sources[file] += '\njakarta.persistence.EntityManager manager;';
    assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes(file) && issue.includes('storage access')));
  });
}
test('rejects query escape hatches without an imported JPA type', () => {
  const sources = fixture(); sources['rest/RecordResource.java'] += ' void read() { handle.createNativeQuery("select id from RECORD"); }';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('storage access')));
});
test('rejects SQL literals assembled outside declared storage', () => {
  const sources = fixture(); sources['domain/WorkflowService.java'] += ' String query = "delete from RecordEntity where id=:id";';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('storage access')));
});
test('rejects a new repository until its physical access and owner are inventoried', () => {
  const sources = fixture(); sources['domain/OtherRepository.java'] = 'class OtherRepository { EntityManager em; }';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('OtherRepository.java')));
});
test('rejects storage and native adapter consumption by a controller outside their declared owners', () => {
  const sources = fixture(); sources['rest/RecordResource.java'] += ' RecordRepository records; KeycloakRouting routing;';
  const issues = checkJavaLayers(sources, policy);
  assert.ok(issues.some(issue => issue.includes('RecordRepository.java') && issue.includes('undeclared consumer')));
  assert.ok(issues.some(issue => issue.includes('KeycloakRouting.java') && issue.includes('undeclared consumer')));
});
test('keeps models independent of workflow and runtime integrations', () => {
  const sources = fixture(); sources['model/Record.java'] += ' WorkflowService workflow; org.keycloak.models.KeycloakSession session;';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('pure model')));
});
for (const [file, dependency] of [
  ['model/Record.java', 'fixture.controller.RequestReader'],
  ['model/Record.java', 'jakarta.ws.rs.core.Response'],
  ['model/Record.java', 'javax.ws.rs.core.Response'],
  ['representations/RecordView.java', 'fixture.domain.RecordEntity'],
]) {
  test(`rejects ${dependency} in ${file}`, () => {
    const sources = fixture();
    sources[file] = `record Sample(${dependency} value) {}`;
    assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes(file) && issue.includes('pure model')));
  });
}
test('storage cannot depend on a controller helper', () => {
  const sources = fixture();
  sources['domain/RecordRepository.java'] = 'class RecordRepository { fixture.controller.RequestReader read; }';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('RecordRepository.java') && issue.includes('upward dependency')));
});
test('storage cannot import HTTP or workflow service classes', () => {
  const sources = fixture(); sources['domain/RecordRepository.java'] += ' WorkflowService workflow; RecordResource http;';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('upward dependency')));
});
test('storage cannot call a lifecycle bridge that composes workflow services', () => {
  const sources = fixture();
  sources['integration/LifecycleBridge.java'] = 'class LifecycleBridge { WorkflowService workflow; }';
  sources['domain/RecordRepository.java'] += ' void save() { integration.LifecycleBridge.record(); }';
  const bridgePolicy = { ...policy, workflowServices: ['integration/LifecycleBridge.java'] };
  assert.ok(checkJavaLayers(sources, bridgePolicy).some(issue => issue.includes('RecordRepository.java')
    && issue.includes('upward dependency')));
});
test('stale workflow bridge inventory fails instead of granting future permissions', () => {
  const bridgePolicy = { ...policy, workflowServices: ['integration/MissingBridge.java'] };
  assert.ok(checkJavaLayers(fixture(), bridgePolicy).some(issue => issue.includes('missing inventory file')
    && issue.includes('MissingBridge.java')));
});
test('entity annotation permission does not allow driver operations', () => {
  const sources = fixture(); sources['domain/RecordEntity.java'] += ' EntityManager em;';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('storage access')));
});
test('comments and quoted examples cannot create fake dependencies or hide following code', () => {
  const sources = fixture();
  sources['model/Record.java'] += '\n// EntityManager em;\nString example="http://example.test/WorkflowService"; /* createQuery() */';
  assert.deepEqual(checkJavaLayers(sources, policy), []);
  sources['model/Record.java'] += '\nEntityManager actual;';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('storage access')));
});
test('stale inventory entries fail instead of quietly granting future file permissions', () => {
  const sources = fixture(); delete sources['domain/RecordRepository.java'];
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('missing inventory file')));
});
test('the current core plugin satisfies the same guard used by CI', async () => {
  const result = await inspectRepository(new URL('../', import.meta.url));
  assert.deepEqual(result.violations, []);
  assert.ok(result.files > 100);
});

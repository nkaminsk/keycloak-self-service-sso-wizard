import test from 'node:test';
import assert from 'node:assert/strict';
import { checkJavaLayers, inspectRepository } from './check-layer-boundaries.mjs';

const repository = 'repositories/records/RecordRepository.java';
const nativeAdapter = 'repositories/records/KeycloakRouting.java';
const workflow = 'services/records/WorkflowService.java';
const resource = 'controllers/RecordResource.java';
const entity = 'models/db/RecordEntity.java';
const model = 'models/records/Record.java';
const request = 'models/api/RecordRequest.java';
const owner = { owner: workflow };
const policy = { persistence: { [repository]: owner }, nativeAdapters: { [nativeAdapter]: owner } };

const fixture = () => ({
  [resource]: 'class RecordResource { WorkflowService workflow; }',
  [workflow]: 'class WorkflowService { RecordRepository records; KeycloakRouting routing; }',
  [repository]: 'import jakarta.persistence.EntityManager; class RecordRepository { EntityManager em; }',
  [nativeAdapter]: 'import org.keycloak.models.KeycloakSession; class KeycloakRouting {}',
  [entity]: 'import jakarta.persistence.*; @Entity class RecordEntity { @Id String id; }',
  [model]: 'record Record(String id) {}',
  [request]: 'record RecordRequest(Record data) {}',
  'controllers/RequestReader.java': 'class RequestReader {}',
  'jobs/RecordCleanup.java': 'class RecordCleanup {}',
  'providers/authentication/RecordProvider.java': 'class RecordProvider {}',
  'services/records/LifecycleBridge.java': 'class LifecycleBridge { WorkflowService workflow; }',
  'actions/ApplyRecord.java': 'class ApplyRecord {}',
  'clients/DirectoryClient.java': 'class DirectoryClient {}',
  'config/DirectoryConfig.java': 'class DirectoryConfig {}',
  'security/RecordAccess.java': 'class RecordAccess {}',
  'errors/InvalidRecord.java': 'class InvalidRecord extends RuntimeException {}',
});

function assertIssue(file, change, reason, custom = policy) {
  const sources = fixture();
  sources[file] = (sources[file] ?? '') + '\n' + change;
  const issues = checkJavaLayers(sources, custom);
  assert.ok(issues.some(issue => issue.startsWith(file + ':') && issue.includes(reason)), issues.join('\n'));
}

test('accepts controllers, workflows, owned storage and pure models, including shared errors', () => {
  const sources = fixture();
  sources[request] += ' InvalidRecord error;';
  assert.deepEqual(checkJavaLayers(sources, policy), []);
});

for (const file of [resource, workflow, model, entity, 'actions/ApplyRecord.java', 'clients/DirectoryClient.java',
  'config/DirectoryConfig.java', 'security/RecordAccess.java', 'jobs/RecordCleanup.java', 'providers/authentication/RecordProvider.java']) {
  test('rejects direct database access from ' + file, () => {
    assertIssue(file, 'jakarta.persistence.EntityManager em;', 'storage access');
  });
}

for (const snippet of [
  'handle.createNativeQuery(query);',
  'session.getEntityManager();',
  'String jpql = "delete from RecordEntity where id=:id";',
  'java.sql.Connection db;',
  'import org.hibernate.Session;',
  'jakarta.persistence.criteria.CriteriaQuery<?> query;',
]) {
  test('rejects database access outside a repository using ' + snippet, () => {
    assertIssue(workflow, snippet, 'storage access');
  });
}

test('a new core persistence repository requires an inventory entry and an owner', () => {
  assertIssue('repositories/records/OtherRepository.java', 'class OtherRepository { EntityManager em; }', 'storage access');
});

test('a native-only adapter does not receive database access from its ownership entry', () => {
  assertIssue(nativeAdapter, ' EntityManager em;', 'storage access');
});

test('a controller may not consume either kind of adapter outside its declared ownership', () => {
  for (const type of ['RecordRepository', 'KeycloakRouting']) {
    assertIssue(resource, type + ' adapter;', 'undeclared consumer');
  }
});

for (const type of ['WorkflowService', 'LifecycleBridge', 'fixture.controllers.RequestReader', 'RecordResource',
  'RecordProvider', 'RecordCleanup', 'ApplyRecord', 'RecordRepository', 'KeycloakRouting', 'DirectoryClient',
  'DirectoryConfig', 'RecordAccess', 'fixture.models.db.RecordEntity', 'org.keycloak.models.KeycloakSession',
  'jakarta.ws.rs.core.Response', 'javax.ws.rs.core.Response']) {
  test('blocks the model/API dependency ' + type, () => {
    assertIssue(request, type + ' dependency;', 'pure model');
  });
}

for (const type of ['WorkflowService', 'LifecycleBridge', 'RecordResource', 'RequestReader', 'RecordProvider',
  'RecordCleanup', 'ApplyRecord']) {
  test('repository cannot depend on ' + type, () => {
    assertIssue(repository, type + ' dependency;', 'upward dependency');
  });
}

test('entity declarations are accepted only as mapped db models', () => {
  assertIssue('repositories/records/Other.java', '@jakarta.persistence.Entity class Other {}', 'entity mapping belongs in models/db');
  assertIssue('models/db/Unmapped.java', 'class Unmapped {}', 'no entity mapping');
  assertIssue(entity, 'RecordResource endpoint;', 'database model depends on');
  assertIssue(entity, 'org.hibernate.Session database;', 'storage access');
  assertIssue(entity, 'jakarta.persistence.Query query;', 'storage access');
  const sources = fixture();
  sources[entity] += ' @org.hibernate.annotations.BatchSize(size = 100) String value;';
  sources['models/api/ProvisioningResource.java'] = 'record ProvisioningResource(String name) {}';
  sources[repository] += ' ProvisioningResource result;';
  assert.deepEqual(checkJavaLayers(sources, policy), []);
});

test('only an HTTP entry point can expose or reference a controller', () => {
  assertIssue(workflow, '@jakarta.ws.rs.GET Object read() { return null; }', 'HTTP endpoints belong in controllers');
  assertIssue('actions/ApplyRecord.java', 'RequestReader request;', 'controller dependency');
  const sources = fixture();
  sources['providers/authentication/RecordProvider.java'] += ' RecordResource resource;';
  assert.deepEqual(checkJavaLayers(sources, policy), []);
});

test('a wildcard import or a dependency in the bundled SCIM module cannot bypass the local role checks', () => {
  const namespace = 'us.illimite.keycloak.idpsetup';
  const sources = {
    [model]: 'package ' + namespace + '.models.records; import ' + namespace + '.services.*; class Record {}',
    [repository]: 'package ' + namespace + '.repositories.records; class RecordRepository { us.illimite.keycloak.scim.services.ProvisioningService workflow; }',
  };
  const issues = checkJavaLayers(sources, {}, namespace);
  assert.ok(issues.some(issue => issue.startsWith(model + ':') && issue.includes('pure model')));
  assert.ok(issues.some(issue => issue.startsWith(repository + ':') && issue.includes('upward dependency')));
});

test('registering a workflow as an adapter cannot grant database access', () => {
  for (const file of [workflow, 'repositories/records/WriterService.java', 'repositories/records/OtherResource.java']) {
    const invalid = { persistence: { [file]: owner } };
    assertIssue(file, 'EntityManager em;', 'cannot be workflows', invalid);
  }
});

test('stale adapter and owner declarations fail', () => {
  for (const file of [repository, nativeAdapter, workflow]) {
    const sources = fixture();
    delete sources[file];
    assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('missing inventory file ' + file)));
  }
});

test('Java comments, quoted URLs and text blocks cannot introduce or hide dependency references', () => {
  const sources = fixture();
  sources[model] += '\n// EntityManager em;\nString example="http://example.test/WorkflowService"; /* createQuery() */';
  sources[model] += '\nString text = """\n RecordRepository repository\n""";';
  assert.deepEqual(checkJavaLayers(sources, policy), []);
  sources[model] += '\nEntityManager actual;';
  assert.ok(checkJavaLayers(sources, policy).some(issue => issue.includes('storage access')));
});

test('a new domain or singular layer cannot recreate the old architecture', () => {
  for (const file of ['domain/Other.java', 'controller/Other.java', 'repository/Other.java', 'Other.java']) {
    assertIssue(file, 'class Other {}', 'role-first package');
  }
});

test('same-named classes resolve by package, explicit import or qualified use', () => {
  const namespace = 'fixture';
  const sources = {
    'models/api/Profile.java': 'package fixture.models.api; public record Profile(String name) {}',
    'controllers/Profile.java': 'package fixture.controllers; public class Profile {}',
    'models/api/Local.java': 'package fixture.models.api; record Local(Profile profile) {}',
    'models/Shared.java': 'package fixture.models; import fixture.models.api.Profile; record Shared(Profile profile) {}',
    'models/Group.java': 'package fixture.models; import fixture.models.api.*; record Group(Profile profile) {}',
  };
  assert.deepEqual(checkJavaLayers(sources, {}, namespace), []);
  for (const reference of [
    'import fixture.controllers.Profile; record Shared(Profile profile) {}',
    'record Shared(fixture.controllers.Profile profile) {}',
    'import fixture.controllers.*; record Shared(Profile profile) {}',
    'import static fixture.controllers.Profile.VALUE; record Shared(String profile) {}',
  ]) {
    sources['models/Shared.java'] = 'package fixture.models; ' + reference;
    const errors = checkJavaLayers(sources, {}, namespace);
    assert.ok(errors.some(error => error.startsWith('models/Shared.java:') && error.includes('controllers/Profile.java')));
  }
});

test('the declared package must match the role and source directory', () => {
  const sources = { [model]: 'package fixture.services; record Record(String id) {}' };
  assert.ok(checkJavaLayers(sources, {}, 'fixture').some(issue => issue.includes('package declaration must match fixture.models.records')));
});

test('standalone SCIM enforces its package boundary, role direction and storage rules without the core owner list', () => {
  const standalone = { standalone: true };
  assert.deepEqual(checkJavaLayers(fixture(), standalone), []);
  assertIssue(workflow, 'us.illimite.keycloak.idpsetup.models.api.CoreRecord core;', 'standalone SCIM', standalone);
  assertIssue(resource, 'EntityManager em;', 'storage access', standalone);
  assertIssue(repository, 'LifecycleBridge bridge;', 'upward dependency', standalone);
  assertIssue(model, 'RecordProvider provider;', 'pure model', standalone);
});

test('the native SCIM expression resolver can only forward its required JPA criteria signature', () => {
  const file = 'providers/scim/ScopedScimProvider.java';
  const imports = ['CriteriaBuilder', 'Expression', 'Root', 'Subquery']
    .map(type => 'import jakarta.persistence.criteria.' + type + ';').join('\n');
  const method = 'public Expression<?> getAttributeExpression(Attribute<?,?> attr, CriteriaBuilder cb, Root<?> root, Subquery<?> sub) { return ScopedAttributeExpressions.resolve(session, kind, attr, cb, root, sub); }';
  const allowed = imports + '\nclass ScopedScimProvider { @Override ' + method + ' }';
  const check = (source, path = file) => checkJavaLayers({ [path]: source }, { standalone: true });
  assert.deepEqual(check(allowed), []);
  for (const source of [
    allowed + '\nEntityManager em;', allowed + '\nRoot<?> secondRoot;',
    allowed.replace('CriteriaBuilder;', '*;'), allowed.replace('return ScopedAttributeExpressions', 'cb.createQuery(); return ScopedAttributeExpressions'),
    allowed.replace('CriteriaBuilder cb, ', ''), allowed.replace('kind, attr, cb', 'kind, cb, attr'),
  ]) {
    assert.ok(check(source).some(issue => issue.includes('storage access')));
  }
  assert.ok(check(allowed, 'providers/scim/OtherProvider.java').some(issue => issue.includes('storage access')));
});

test('an upward exception is limited to the exact files and fails if the dependency is removed', () => {
  const bridge = 'services/records/LifecycleBridge.java';
  const legacy = { ...policy, upwardExceptions: { [repository]: [bridge] } };
  const sources = fixture();
  sources[repository] += ' LifecycleBridge lifecycle;';
  assert.deepEqual(checkJavaLayers(sources, legacy), []);
  assertIssue(nativeAdapter, 'LifecycleBridge lifecycle;', 'upward dependency', legacy);
  assertIssue(repository, 'WorkflowService workflow;', 'upward dependency', legacy);
  assert.ok(checkJavaLayers(fixture(), legacy).some(issue => issue.includes('unused upward dependency exception')));
  delete sources[bridge];
  assert.ok(checkJavaLayers(sources, legacy).some(issue => issue.includes('missing inventory file ' + bridge)));
});

test('CI scans both the core plugin and standalone SCIM using their own source roots', async () => {
  const result = await inspectRepository(new URL('../', import.meta.url));
  assert.deepEqual(result.violations, []);
  assert.ok(result.modules.core > 100);
  assert.ok(result.modules.scim > 40);
});

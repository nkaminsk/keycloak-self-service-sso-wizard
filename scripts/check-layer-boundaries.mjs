import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Core database adapters and the native catalog fallback have restricted owners and composition entry points.
export const layerPolicy = {
  persistence: {
    'repositories/catalog/ConnectionCatalogRepository.java': { owner: 'services/connections/ConnectionCatalogService.java' },
    'repositories/audit/SetupAuditRepository.java': { owner: 'services/audit/SetupAuditService.java' },
    'repositories/limits/SetupRateLimitRepository.java': { owner: 'security/SetupRateLimiter.java' },
    'repositories/connections/NativeIdentityProviderRepository.java': { owner: 'services/invitations/IdentityProviderSetupService.java', consumers: ['services/invitations/SetupLinkProvisioningService.java'] },
    'repositories/connections/TargetUpdateGuardRepository.java': { owner: 'services/invitations/IdentityProviderSetupService.java', consumers: ['services/invitations/SetupLinkProvisioningService.java'] },
    'repositories/invitations/SetupLinkRepository.java': {
      owner: 'services/invitations/IdentityProviderSetupService.java',
      consumers: ['services/invitations/SetupLinkProvisioningService.java', 'services/probes/ProbeActivityRecorder.java', 'services/sessions/SetupSessionService.java',
        'providers/authentication/SetupProbeAuthenticator.java', 'providers/broker/DraftBrokerGuard.java', 'jobs/SetupMaintenance.java',
        'providers/events/IdpSetupMaintenanceListenerFactory.java'],
    },
    'repositories/workspace/WorkspaceRepository.java': {
      owner: 'controllers/SetupWorkspaceResource.java', consumers: ['services/invitations/IdentityProviderSetupService.java'],
    },
    'repositories/profiles/SetupProfileRepository.java': { owner: 'services/profiles/SetupProfileService.java' },
    'repositories/realms/SetupRealmCleanup.java': { owner: 'providers/events/IdpSetupMaintenanceListenerFactory.java' },
    'repositories/integrations/OutboxEventRepository.java': {
      owner: 'services/integrations/OutboxService.java', consumers: ['repositories/realms/SetupRealmCleanup.java'],
    },
    'repositories/integrations/OutboxStore.java': {
      owner: 'services/integrations/OutboxDispatcher.java',
      consumers: ['jobs/OutboxCleanupTask.java', 'providers/events/IdpSetupMaintenanceListenerFactory.java'],
    },
    'repositories/integrations/IntegrationInspectionRepository.java': {
      owner: 'services/integrations/SetupIntegrationService.java', consumers: ['services/integrations/OutboxDiagnostics.java'],
    },
    'repositories/integrations/RealmNotificationRepository.java': { owner: 'services/integrations/RealmNotificationManagement.java' },
  },
  nativeAdapters: {
    'repositories/catalog/ModelConnectionCatalogRepository.java': { owner: 'services/connections/ConnectionCatalogService.java' },
  },
};

const modules = {
  core: { directory: 'src/main/java', namespace: 'us.illimite.keycloak.idpsetup', policy: layerPolicy },
  scim: {
    directory: 'addons/scim/src/main/java',
    namespace: 'us.illimite.keycloak.scim',
    policy: {
      standalone: true,
      upwardExceptions: {
        // The Keycloak directory adapter delegates ownership-checked reads and mutations to the provisioning lifecycle.
        'repositories/directory/KeycloakScopedScimBackend.java': ['services/ProvisioningService.java'],
      },
    },
  },
};

const roles = new Set(['actions', 'clients', 'config', 'controllers', 'errors', 'jobs', 'models', 'providers',
  'repositories', 'security', 'services']);
const workflowRoles = new Set(['actions', 'controllers', 'jobs', 'providers', 'services']);

function lex(source) {
  const strings = [];
  // Keep quoted URLs from being mistaken for comments; Java text blocks are handled as one literal.
  const code = source.replace(/"""[\s\S]*?"""|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g, token => {
    if (token.startsWith('"')) strings.push(token);
    return token.replace(/[^\r\n]/g, ' ');
  });
  return { code, strings };
}
const nameOf = file => path.posix.basename(file, '.java');
const roleOf = file => file.split('/')[0];
const isDbModel = file => file.startsWith('models/db/');
const isPureModel = file => roleOf(file) === 'models' && !isDbModel(file);
const isWorkflow = file => workflowRoles.has(roleOf(file))
  || (roleOf(file) !== 'models' && /(?:Service|Resource)\.java$/.test(file));

const rawDriver = /\b(?:EntityManager(?:Factory)?|EntityTransaction|JpaConnectionProvider|Query|TypedQuery|StoredProcedureQuery|CriteriaBuilder|CriteriaQuery|LockModeType)\b|\b(?:java\.sql|javax\.sql)\.|\borg\.hibernate\.(?!annotations\.)|\.\s*(?:getEntityManager|createQuery|createNamedQuery|createNativeQuery|prepareStatement|prepareCall|executeUpdate)\s*\(/;
const jpaType = /\b(?:jakarta|javax)\.persistence\.|\borg\.hibernate\.annotations\./;
const entityMapping = /@\s*(?:(?:jakarta|javax)\.persistence\.)?Entity\b/;
const modelRuntime = /\borg\.keycloak\.|\b(?:jakarta|javax)\.(?:persistence|ws\.rs)\./;
const sqlLiteral = /\b(?:select\s+[\w.*]+[\s\S]*?\sfrom\s|delete\s+from\s|update\s+\w+\s+\w*\s*set\s|insert\s+into\s)/i;

function storageCode(file, code, policy) {
  // Keycloak requires JPA criteria types in this SCIM SPI. Only its forwarding override can use them.
  if (!policy.standalone || file !== 'providers/scim/ScopedScimProvider.java') return code;
  const forwarder = new RegExp([
    String.raw`\bpublic\s+Expression\s*<\s*\?\s*>\s+getAttributeExpression\s*\(`,
    String.raw`\s*Attribute\s*<\s*\?\s*,\s*\?\s*>\s+(\w+)\s*,\s*CriteriaBuilder\s+(\w+)\s*,`,
    String.raw`\s*Root\s*<\s*\?\s*>\s+(\w+)\s*,\s*Subquery\s*<\s*\?\s*>\s+(\w+)\s*\)\s*\{`,
    String.raw`\s*return\s+ScopedAttributeExpressions\s*\.\s*resolve\s*\(`,
    String.raw`\s*session\s*,\s*kind\s*,\s*\1\s*,\s*\2\s*,\s*\3\s*,\s*\4\s*\)\s*;\s*\}`,
  ].join(''));
  if (!forwarder.test(code)) return code;
  const imports = /\bimport\s+jakarta\.persistence\.criteria\.(?:CriteriaBuilder|Expression|Root|Subquery)\s*;/g;
  const rest = code.replace(imports, '').replace(forwarder, '');
  return /\b(?:CriteriaBuilder|Expression|Root|Subquery)\b/.test(rest) ? code : rest;
}

function forbiddenDependency(file, target) {
  if (isPureModel(file) && !isPureModel(target) && roleOf(target) !== 'errors') return 'pure model depends on ';
  if (isDbModel(file) && !['models', 'errors'].includes(roleOf(target))) return 'database model depends on ';
  if (roleOf(file) === 'repositories' && isWorkflow(target)) return 'repository has an upward dependency on ';
  if (roleOf(target) === 'controllers' && !['controllers', 'providers'].includes(roleOf(file))) {
    return 'controller dependency outside an HTTP entry point: ';
  }
}

function referencedFiles(file, code, files, namespace) {
  const names = new Set(code.match(/[A-Za-z_$][\w$]*/g));
  if (!namespace) return files.filter(target => names.has(nameOf(target)));

  const currentPackage = path.posix.dirname(file);
  const localTypes = new Set(files.filter(target => path.posix.dirname(target) === currentPackage).map(nameOf));
  const imports = [...code.matchAll(/\bimport\s+([\w.$]+)\s*;/g)].map(match => match[1]);
  const importedTypes = new Set(imports.map(name => name.split('.').at(-1)));
  const wildcardPackages = new Set([...code.matchAll(/\bimport\s+([\w.$]+)\.\*\s*;/g)].map(match => match[1]));
  const simpleNames = new Set([...code.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)/g)].map(match => match[1]));
  const qualified = new Set();
  for (const [chain] of code.matchAll(/[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+/g)) {
    if (!chain.startsWith(namespace + '.')) continue;
    const parts = chain.slice(namespace.length + 1).split('.');
    // A reference may continue past its source type into a nested class or static member.
    for (let length = 1; length <= parts.length; length++) qualified.add(parts.slice(0, length).join('/'));
  }
  return files.filter(target => {
    if (qualified.has(target.slice(0, -'.java'.length))) return true;
    const name = nameOf(target);
    if (!simpleNames.has(name) || importedTypes.has(name)) return false;
    const directory = path.posix.dirname(target);
    if (directory === currentPackage) return true;
    return !localTypes.has(name) && wildcardPackages.has(namespace + '.' + directory.replaceAll('/', '.'));
  });
}

function inspectDependencies(file, code, files, policy, namespace) {
  const issues = [];
  const dependencies = referencedFiles(file, code, files, namespace);
  const upward = policy.upwardExceptions?.[file] ?? [];
  for (const target of dependencies) {
    if (target === file) continue;
    const reason = forbiddenDependency(file, target);
    if (reason && !upward.includes(target)) issues.push(file + ': ' + reason + target);
    const adapter = policy.persistence?.[target] ?? policy.nativeAdapters?.[target];
    if (adapter && file !== adapter.owner && !adapter.consumers?.includes(file)) {
      issues.push(file + ': undeclared consumer of ' + target + ' (owner ' + adapter.owner + ')');
    }
  }
  // A wildcard import or a reference into the other module has no local source filename to match.
  const qualifiedNames = /\b(us\.illimite\.keycloak\.(?:idpsetup|scim))\.([\w.]+\*?)/g;
  for (const [, project, name] of code.matchAll(qualifiedNames)) {
    if (project === namespace && !name.endsWith('.*')) continue;
    const reason = forbiddenDependency(file, name.replaceAll('.', '/') + '.java');
    if (reason) issues.push(file + ': ' + reason + project + '.' + name);
  }
  for (const target of upward) {
    if (!dependencies.includes(target)) issues.push(file + ': unused upward dependency exception for ' + target);
  }
  return issues;
}

function inspectInventory(files, policy) {
  const issues = [];
  const exists = file => files.includes(file);
  for (const [file, adapter] of Object.entries({ ...policy.persistence, ...policy.nativeAdapters })) {
    for (const declared of [file, adapter.owner, ...(adapter.consumers ?? [])]) {
      if (!exists(declared)) issues.push(file + ': missing inventory file ' + declared);
    }
    if (roleOf(file) !== 'repositories' || isWorkflow(file)) {
      issues.push(file + ': storage adapters must be repositories and cannot be workflows or HTTP resources');
    }
  }
  for (const [file, targets] of Object.entries(policy.upwardExceptions ?? {})) {
    for (const declared of [file, ...targets]) {
      if (!exists(declared)) issues.push(file + ': missing inventory file ' + declared);
    }
    if (roleOf(file) !== 'repositories' || targets.some(target => !isWorkflow(target))) {
      issues.push(file + ': only repositories can declare an exception for a specific workflow dependency');
    }
  }
  return issues;
}

export function checkJavaLayers(sources, policy = layerPolicy, namespace) {
  const files = Object.keys(sources);
  const issues = inspectInventory(files, policy);
  for (const file of files) {
    const { code, strings } = lex(sources[file]);
    const role = roleOf(file);
    const entity = isDbModel(file);
    if (!roles.has(role)) issues.push(file + ': expected a role-first package');
    if (role !== 'controllers' && /@\s*(?:(?:jakarta|javax)\.ws\.rs\.)?(?:GET|POST|PATCH|PUT|DELETE|HEAD|OPTIONS|Path)\b/.test(code)) {
      issues.push(file + ': HTTP endpoints belong in controllers');
    }
    if (namespace) {
      const actual = /\bpackage\s+([\w.]+)\s*;/.exec(code)?.[1];
      const expected = namespace + '.' + path.posix.dirname(file).replaceAll('/', '.');
      if (actual !== expected) issues.push(file + ': package declaration must match ' + expected);
    }
    if (policy.standalone && /\bus\.illimite\.keycloak\.idpsetup\b/.test(code)) {
      issues.push(file + ': standalone SCIM depends on the core plugin');
    }
    const physical = storageCode(file, code, policy);
    const storage = rawDriver.test(physical) || (!entity && (jpaType.test(physical) || strings.some(value => sqlLiteral.test(value))));
    if (storage && (role !== 'repositories' || isWorkflow(file) || (policy.persistence && !Object.hasOwn(policy.persistence, file)))) {
      issues.push(file + ': storage access outside a declared persistence repository');
    }
    if (entity !== entityMapping.test(code)) {
      issues.push(file + (entity ? ': database model has no entity mapping' : ': entity mapping belongs in models/db'));
    }
    if (isPureModel(file) && modelRuntime.test(code)) issues.push(file + ': pure model depends on native, HTTP or JPA runtime');
    issues.push(...inspectDependencies(file, code, files, policy, namespace));
  }
  return issues.sort();
}

async function inspectModule(root, { directory, namespace, policy }) {
  const java = path.join(root, directory);
  const base = path.join(java, ...namespace.split('.'));
  const sources = {};
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) await visit(file);
      else if (entry.isFile() && entry.name.endsWith('.java')) {
        sources[path.relative(base, file).split(path.sep).join('/')] = await readFile(file, 'utf8');
      }
    }
  }
  await visit(java);
  return { files: Object.keys(sources).length, violations: checkJavaLayers(sources, policy, namespace) };
}

export async function inspectRepository(root = new URL('../', import.meta.url)) {
  const directory = root instanceof URL ? fileURLToPath(root) : root;
  const results = {};
  const violations = [];
  for (const [name, module] of Object.entries(modules)) {
    const result = await inspectModule(directory, module);
    results[name] = result.files;
    violations.push(...result.violations.map(issue => name + '/' + issue));
  }
  return { modules: results, violations };
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  try {
    const result = await inspectRepository(process.argv[2] ? path.resolve(process.argv[2]) : undefined);
    if (result.violations.length) {
      console.error(result.violations.join('\n')); process.exitCode = 1;
    } else {
      console.log('Layer boundaries: ' + result.modules.core + ' core and ' + result.modules.scim + ' standalone SCIM Java files checked.');
    }
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}

import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

// Exact files, never directory exemptions. Additional consumers are native lifecycle/composition entry points.
export const layerPolicy = {
  persistence: {
    'repository/ConnectionCatalogRepository.java': { owner: 'service/ConnectionCatalogService.java' },
    'audit/SetupAuditRepository.java': { owner: 'audit/SetupAuditService.java' },
    'security/SetupRateLimitRepository.java': { owner: 'security/SetupRateLimiter.java' },
    'repository/NativeIdentityProviderRepository.java': { owner: 'service/IdentityProviderSetupService.java', consumers: ['service/SetupLinkProvisioningService.java'] },
    'repository/TargetUpdateGuardRepository.java': { owner: 'service/IdentityProviderSetupService.java', consumers: ['service/SetupLinkProvisioningService.java'] },
    'repository/SetupLinkRepository.java': {
      owner: 'service/IdentityProviderSetupService.java',
      consumers: ['service/SetupLinkProvisioningService.java', 'probe/ProbeActivityRecorder.java', 'security/SetupSessionService.java',
        'auth/SetupProbeAuthenticator.java', 'broker/DraftBrokerGuard.java', 'maintenance/SetupMaintenance.java',
        'maintenance/IdpSetupMaintenanceListenerFactory.java'],
    },
    'repository/WorkspaceRepository.java': {
      owner: 'controller/SetupWorkspaceResource.java', consumers: ['service/IdentityProviderSetupService.java'],
    },
    'profile/SetupProfileRepository.java': { owner: 'profile/SetupProfileService.java' },
    'jpa/SetupRealmCleanup.java': { owner: 'maintenance/IdpSetupMaintenanceListenerFactory.java' },
    'integration/OutboxEventRepository.java': {
      owner: 'integration/OutboxService.java', consumers: ['jpa/SetupRealmCleanup.java'],
    },
    'integration/OutboxStore.java': {
      owner: 'integration/OutboxDispatcher.java',
      consumers: ['integration/OutboxCleanupTask.java', 'maintenance/IdpSetupMaintenanceListenerFactory.java'],
    },
    'integration/IntegrationInspectionRepository.java': {
      owner: 'integration/SetupIntegrationService.java', consumers: ['integration/OutboxDiagnostics.java'],
    },
    'integration/RealmNotificationRepository.java': { owner: 'integration/RealmNotificationManagement.java' },
  },
  nativeAdapters: {
    'repository/ModelConnectionCatalogRepository.java': { owner: 'service/ConnectionCatalogService.java' },
  },
  workflowServices: ['integration/RealmNotificationManagement.java', 'integration/OutboxDiagnostics.java',
    'integration/LifecycleOutbox.java'],
  entities: [
    'audit/SetupAuditEventEntity.java',
    'jpa/IdentityProviderSetupLinkEntity.java', 'jpa/TargetUpdateGuardEntity.java',
    'profile/SetupProfileEntity.java', 'profile/SetupProfileRevisionEntity.java', 'profile/SetupBrandAssetEntity.java',
    'security/SetupRateLimitEntity.java', 'integration/IntegrationEventEntity.java',
    'integration/RealmNotificationEntity.java', 'integration/WebhookTargetEntity.java', 'integration/WebhookDeliveryEntity.java',
  ],
};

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
const references = (code, name) => new RegExp(`\\b${name}\\b`).test(code);
const rawDriver = /\b(?:EntityManager(?:Factory)?|JpaConnectionProvider|TypedQuery|CriteriaBuilder|LockModeType)\b|\bimport\s+(?:java\.sql|javax\.sql|org\.hibernate)\.|\.\s*(?:createQuery|createNamedQuery|createNativeQuery|prepareStatement|prepareCall)\s*\(/;
const jpaImport = /\bimport\s+(?:jakarta|javax)\.persistence\./;
const sqlLiteral = /\b(?:select\s+[\w.*]+[\s\S]*?\sfrom\s|delete\s+from\s|update\s+\w+\s+\w*\s*set\s|insert\s+into\s)/i;

export function checkJavaLayers(sources, policy = layerPolicy) {
  const violations = [];
  const persistence = policy.persistence ?? {}, native = policy.nativeAdapters ?? {};
  const entities = new Set(policy.entities ?? []);
  const adapters = { ...persistence, ...native };
  for (const [file, entry] of Object.entries(adapters)) {
    for (const declared of [file, entry.owner, ...(entry.consumers ?? [])]) {
      if (!(declared in sources)) violations.push(`${file}: missing inventory file ${declared}`);
    }
  }
  for (const file of entities) {
    if (!(file in sources)) violations.push(`${file}: missing inventory file`);
  }
  for (const file of policy.workflowServices ?? []) {
    if (!(file in sources)) violations.push(`${file}: missing inventory file`);
  }
  const applicationTypes = Object.keys(sources).filter(file => file.startsWith('controller/') || /(?:Service|Resource)\.java$/.test(file)
    || (policy.workflowServices ?? []).includes(file)).map(nameOf);
  const modelForbiddenTypes = [...applicationTypes, ...Object.keys(adapters).map(nameOf), ...Array.from(entities, nameOf)];
  for (const [file, source] of Object.entries(sources)) {
    const { code, strings } = lex(source);
    const isEntity = entities.has(file), isPersistence = Object.hasOwn(persistence, file);
    const hasStorage = rawDriver.test(code) || (!isEntity && jpaImport.test(code))
      || (!isEntity && strings.some(value => sqlLiteral.test(value)));
    if (hasStorage && !isPersistence) violations.push(`${file}: storage access outside a declared persistence adapter`);
    if (isPersistence && /(?:Service|Resource)\.java$/.test(file))
      violations.push(`${file}: workflow/HTTP classes cannot be declared as persistence adapters`);
    if (isEntity && !/@Entity\b/.test(code)) violations.push(`${file}: declared entity has no entity mapping`);
    if (!isEntity && /@Entity\b/.test(code)) violations.push(`${file}: entity mapping is missing from the inventory`);
    if (/^(?:model|representations)\//.test(file)) {
      if (/\borg\.keycloak\.|\b(?:jakarta|javax)\.(?:persistence|ws\.rs)\./.test(code)
          || modelForbiddenTypes.some(name => references(code, name)))
        violations.push(`${file}: pure model depends on HTTP, a workflow, persistence or native runtime`);
    }
    if (isPersistence && applicationTypes.some(name => references(code, name)))
      violations.push(`${file}: persistence adapter has an upward dependency on HTTP/workflow code`);
    for (const [adapter, entry] of Object.entries(adapters)) {
      if (file !== adapter && references(code, nameOf(adapter))
          && file !== entry.owner && !(entry.consumers ?? []).includes(file))
        violations.push(`${file}: undeclared consumer of ${adapter} (owner ${entry.owner})`);
    }
  }
  return violations.sort();
}

export async function inspectRepository(root = new URL('../', import.meta.url)) {
  const base = path.join(root instanceof URL ? fileURLToPath(root) : root,
    'src/main/java/us/illimite/keycloak/idpsetup');
  const sources = {};
  async function visit(directory) {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const file = path.join(directory, entry.name);
      if (entry.isDirectory()) await visit(file);
      else if (entry.name.endsWith('.java')) sources[path.relative(base, file).split(path.sep).join('/')] = await readFile(file, 'utf8');
    }
  }
  await visit(base);
  return { files: Object.keys(sources).length, persistenceAdapters: Object.keys(layerPolicy.persistence).length,
    nativeAdapters: Object.keys(layerPolicy.nativeAdapters).length, violations: checkJavaLayers(sources) };
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  try {
    const result = await inspectRepository(process.argv[2] ? path.resolve(process.argv[2]) : undefined);
    if (result.violations.length) {
      console.error(result.violations.join('\n')); process.exitCode = 1;
    } else console.log(`Layer boundaries: ${result.files} core Java files, ${result.persistenceAdapters} persistence adapters, ${result.nativeAdapters} domain native adapters; no violations.`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}

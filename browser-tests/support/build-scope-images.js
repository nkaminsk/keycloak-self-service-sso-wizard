// Build disposable qualification images from already packaged provider JARs.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const root = fileURLToPath(new URL('../../', import.meta.url));
const output = path.join(root, 'target', 'sso-scope-images');
const providerVersion = '1.0.0-SNAPSHOT';
const keycloakVersion = '26.8.2';
const providerNames = { core: 'keycloak-self-service-sso-wizard', addon: 'keycloak-scim-provisioning' };
const artifacts = {
  core: path.join(root, 'target', `${providerNames.core}-${providerVersion}.jar`),
  addon: path.join(root, 'addons', 'scim', 'target', `${providerNames.addon}-${providerVersion}.jar`),
};
const coreOnly = process.argv.includes('--core-only');
const includeMysql = process.argv.includes('--mysql');
const cases = [
  { name: 'core-org', part: 'core' },
  { name: 'core-noorg', part: 'core', organizations: false },
  ...(coreOnly ? [] : [
    { name: 'addon', part: 'addon', provisioning: true },
    { name: 'both', part: 'core', provisioning: true },
    { name: 'addon-auth', part: 'addon', provisioning: true, relativePath: '/auth' },
    { name: 'both-auth', part: 'core', provisioning: true, relativePath: '/auth' },
    ...(includeMysql ? [{ name: 'addon-mysql', part: 'addon', provisioning: true, database: 'mysql' }] : []),
  ]),
];

const parts = [...new Set(cases.map(({ part }) => part))];
const hashes = Object.fromEntries(await Promise.all(parts.map(async part => [
  part, createHash('sha256').update(await readFile(artifacts[part])).digest('hex'),
])));
await mkdir(output, { recursive: true });
const stage = await mkdtemp(path.join(output, 'build-'));
const images = {};

for (const { name, part, organizations = true, provisioning = false, database = 'postgres', relativePath = '/' } of cases) {
  const context = path.join(stage, name);
  await mkdir(context);
  const providerFile = `${providerNames[part]}.jar`;
  await copyFile(artifacts[part], path.join(context, providerFile));
  const features = organizations ? 'organization,admin-fine-grained-authz:v2' : 'admin-fine-grained-authz:v2';
  await writeFile(path.join(context, 'Dockerfile'), `FROM quay.io/keycloak/keycloak:${keycloakVersion}
ENV KC_DB=${database} KC_HTTP_RELATIVE_PATH=${relativePath} KC_HEALTH_ENABLED=true KC_METRICS_ENABLED=true
ENV KC_FEATURES=${features} KC_IDP_SETUP_PROVISIONING_ENABLED=${provisioning}
${organizations ? '' : 'ENV KC_FEATURES_DISABLED=organization\n'}COPY ${providerFile} /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
`);
  const image = `${providerNames.core}:sso-split-${name}`;
  await exec('docker', ['build', '-t', image, context], { timeout: 600_000, maxBuffer: 8 * 1024 * 1024 });
  const { stdout } = await exec('docker', ['image', 'inspect', image, '--format', '{{.Id}}']);
  const id = stdout.trim();
  images[name] = { image, id, database, relativePath, organizationsFeature: organizations, jars: { [part]: hashes[part] } };
  console.log(`${name}: ${id}`);
}
await writeFile(path.join(output, 'images.json'), JSON.stringify(images, null, 2) + '\n');

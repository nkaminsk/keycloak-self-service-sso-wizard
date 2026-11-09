import { execFileSync } from 'node:child_process';
import { readdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const metadata = ['META-INF/MANIFEST.MF', 'META-INF/LICENSE',
  'META-INF/maven/us.illimite.keycloak/keycloak-self-service-sso-wizard/pom.xml',
  'META-INF/maven/us.illimite.keycloak/keycloak-self-service-sso-wizard/pom.properties'];

export function checkDistributionEntries(entries, resources, sources) {
  const expected = new Set([...metadata, ...resources]);
  const javaSources = new Set(sources);
  const files = entries.filter(name => !name.endsWith('/'));
  const seen = new Set(), violations = [];
  for (const name of files) {
    if (seen.has(name)) violations.push(`Duplicate archive entry: ${name}`);
    seen.add(name);
    if (name.endsWith('.class')) {
      const source = name.replace(/(?:\$[^/]*)?\.class$/, '.java');
      if (!javaSources.has(source)) violations.push(`Class without current source: ${name}`);
    } else if (!expected.has(name)) violations.push(`Unexpected packaged resource: ${name}`);
  }
  for (const name of expected) if (!seen.has(name)) violations.push(`Missing packaged resource: ${name}`);
  for (const source of sources) {
    if (/(?:^|\/)(?:package|module)-info\.java$/.test(source)) continue;
    const name = source.replace(/\.java$/, '.class');
    if (!seen.has(name)) violations.push(`Missing primary class: ${name}`);
  }
  return violations.sort();
}

async function filesUnder(directory, prefix = '') {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const name = prefix + entry.name;
    if (entry.isDirectory()) files.push(...await filesUnder(path.join(directory, entry.name), `${name}/`));
    else if (entry.isFile()) files.push(name);
  }
  return files;
}

export async function inspectDistribution(jar, root = fileURLToPath(new URL('../', import.meta.url))) {
  const [resources, sources, provisioningResources, provisioningSources] = await Promise.all([
    filesUnder(path.join(root, 'src/main/resources')),
    filesUnder(path.join(root, 'src/main/java')),
    filesUnder(path.join(root, 'addons/scim/src/main/resources')),
    filesUnder(path.join(root, 'addons/scim/src/main/java')),
  ]);
  // The main provider owns SPI registrations and CDI discovery. The standalone files are excluded by Maven.
  const bundled = provisioningResources.filter(name =>
    name !== 'META-INF/beans.xml' && !name.startsWith('META-INF/services/'));
  const listing = execFileSync('jar', ['--list', '--file', path.resolve(jar)],
    { encoding: 'utf8', timeout: 10_000, maxBuffer: 4 * 1024 * 1024 });
  return checkDistributionEntries(listing.split(/\r?\n/).filter(Boolean), [...resources, ...bundled],
    [...sources, ...provisioningSources].filter(name => name.endsWith('.java')));
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  try {
    if (process.argv.length !== 3) throw new Error('Usage: node scripts/check-distribution.mjs <provider.jar>');
    const violations = await inspectDistribution(process.argv[2]);
    if (violations.length) {
      console.error(violations.join('\n')); process.exitCode = 1;
    } else console.log('Distribution inventory contains only current resources and source-owned classes.');
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}

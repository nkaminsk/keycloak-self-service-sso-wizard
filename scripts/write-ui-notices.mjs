import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

// Read only this SPA's locked production graph: public and owner builds run independently in CI.
const thirdParty = new URL('../src/main/resources/META-INF/third-party/', import.meta.url);
const licenseName = /^(?:licen[cs]e|copying)(?:[._-].*)?$/i;
const noticeName = /^(?:licen[cs]e|copying|notice|copyright(?:notice)?)(?:[._-].*)?$/i;
const lf = text => text.replace(/\r\n?/g, '\n').trimEnd() + '\n';

async function legalFiles(directory, relative = '') {
  const files = [];
  for (const entry of (await readdir(path.join(directory, relative), { withFileTypes: true })).sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) {
    const file = path.posix.join(relative, entry.name);
    if (entry.isDirectory() && !['node_modules', '.git'].includes(entry.name)) files.push(...await legalFiles(directory, file));
    else if (entry.isFile() && noticeName.test(entry.name)) {
      const text = lf(await readFile(path.join(directory, file), 'utf8'));
      if (text.trim()) files.push({ file, text, license: licenseName.test(entry.name) });
    }
  }
  return files;
}

async function generate(project, output) {
  const lock = JSON.parse(await readFile(path.join(project, 'package-lock.json'), 'utf8'));
  if (!lock.packages || lock.lockfileVersion < 2) throw new Error('A package-lock with its production package inventory is required');
  const groups = new Map();
  for (const [location, locked] of Object.entries(lock.packages).sort()) {
    if (!location || locked.dev) continue;
    const directory = path.join(project, location);
    const installed = JSON.parse(await readFile(path.join(directory, 'package.json'), 'utf8'));
    const id = `${installed.name}@${locked.version}`;
    if (!locked.version || installed.version !== locked.version) throw new Error(`${id}: installed version is ${installed.version}; run npm ci`);
    const files = await legalFiles(directory);
    // The 5.4.2 npm tarball omits its upstream license; this fallback is version-specific and pinned in SOURCES.md.
    if (!files.some(file => file.license) && id === '@patternfly/patternfly@5.4.2') {
      files.push({ file: 'upstream/LICENSE.txt', text: lf(await readFile(new URL('patternfly-5.4.2-LICENSE.txt', thirdParty), 'utf8')), license: true });
    }
    if (!files.some(file => file.license)) throw new Error(`${id}: missing complete license text`);
    if (!groups.has(id)) groups.set(id, { license: locked.license ?? 'See complete texts below', texts: new Map() });
    const group = groups.get(id);
    for (const file of files) {
      if (!group.texts.has(file.text)) group.texts.set(file.text, new Set());
      group.texts.get(file.text).add(file.file);
    }
  }
  const app = lock.packages['']?.name ?? lock.name ?? 'UI';
  let text = `${app} — third-party notices\n\nGenerated from this SPA's package-lock.json production dependency inventory.\nIncludes complete legal texts, including vendored notices, from installed packages.\nThe inventory can include dependency code removed by the production bundler.\n\n`;
  for (const [id, group] of [...groups].sort()) {
    text += `===== ${id} (${group.license}) =====\n\n`;
    for (const [body, sources] of group.texts) text += `--- ${[...sources].sort().join(', ')} ---\n\n${body}\n`;
  }
  if (groups.has('@patternfly/patternfly@5.4.2')) {
    text += '===== Red Hat Display, Red Hat Text and Red Hat Mono fonts =====\n\n';
    text += 'Distributed with @patternfly/patternfly@5.4.2. Font metadata also credits:\n';
    text += 'Copyright 2021 The Red Hat Project Authors (https://github.com/RedHatOfficial/RedHatFont)\n\n';
    text += lf(await readFile(new URL('RedHatFont-OFL.txt', thirdParty), 'utf8'));
  }
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, lf(text), 'utf8');
  console.log(`Wrote ${groups.size} production dependency notices: ${path.basename(output)}`);
}

try {
  const [project, output] = process.argv.slice(2);
  if (!project || !output) throw new Error('Usage: node write-ui-notices.mjs <SPA directory> <output file>');
  await generate(path.resolve(project), path.resolve(output));
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}

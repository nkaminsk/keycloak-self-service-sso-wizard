import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
const cwd = fileURLToPath(new URL('../..', import.meta.url));
for (const app of ['ui', 'admin-ui']) {
  const command = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32' ? ['/d', '/s', '/c', `npm.cmd --prefix ${app} run build`]
    : ['--prefix', app, 'run', 'build'];
  const result = spawnSync(command, args, { cwd, stdio: 'inherit' });
  if (result.status !== 0) process.exit(result.status || 1);
}
// Maven's incremental resource copy retains deleted hashed bundles. Preserve the evidence directory
// while clearing only these owned output trees so the JAR matches the current frontend resources.
const classes = path.resolve(cwd, 'target/classes');
for (const app of ['idp-setup-ui', 'idp-setup-admin-ui']) {
  const output = path.resolve(classes, app);
  if (path.dirname(output) !== classes) throw new Error('Refusing frontend cleanup outside target/classes');
  rmSync(output, { recursive: true, force: true });
}
const command = process.platform === 'win32' ? 'cmd.exe' : './mvnw';
const args = process.platform === 'win32' ? ['/d', '/s', '/c', '.\\mvnw.cmd -B -ntp package'] : ['-B', '-ntp', 'package'];
const result = spawnSync(command, args, { cwd, stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status || 1);
const jar = readFileSync(new URL('../../target/keycloak-self-service-sso-wizard-1.0.0-SNAPSHOT.jar', import.meta.url));
console.log(`Candidate JAR SHA256 ${createHash('sha256').update(jar).digest('hex')}`);
console.log(`Candidate revision ${execFileSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8' }).trim()}`);
console.log(`Working tree ${execFileSync('git', ['status', '--porcelain'], { cwd, encoding: 'utf8' }).trim() ? 'has local changes' : 'clean'}`);

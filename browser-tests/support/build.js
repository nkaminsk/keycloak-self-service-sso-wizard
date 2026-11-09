import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { inspectDistribution } from '../../scripts/check-distribution.mjs';
const cwd = fileURLToPath(new URL('../..', import.meta.url));
for (const app of ['ui', 'admin-ui', 'addons/scim/admin-ui']) {
  const command = process.platform === 'win32' ? 'cmd.exe' : 'npm';
  const args = process.platform === 'win32' ? ['/d', '/s', '/c', `npm.cmd --prefix ${app} run build`]
    : ['--prefix', app, 'run', 'build'];
  const result = spawnSync(command, args, { cwd, stdio: 'inherit' });
  if (result.status !== 0) process.exit(result.status || 1);
}
const command = process.platform === 'win32' ? 'cmd.exe' : './mvnw';
const args = process.platform === 'win32' ? ['/d', '/s', '/c', '.\\mvnw.cmd -B -ntp clean package'] : ['-B', '-ntp', 'clean', 'package'];
const result = spawnSync(command, args, { cwd, stdio: 'inherit' });
if (result.status !== 0) process.exit(result.status || 1);
const jarPath = fileURLToPath(new URL('../../target/keycloak-self-service-sso-wizard-1.0.0-SNAPSHOT.jar', import.meta.url));
const violations = await inspectDistribution(jarPath, cwd);
if (violations.length) throw new Error(violations.join('\n'));
const jar = readFileSync(jarPath);
console.log(`Candidate JAR SHA256 ${createHash('sha256').update(jar).digest('hex')}`);
console.log(`Candidate revision ${execFileSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8' }).trim()}`);
console.log(`Working tree ${execFileSync('git', ['status', '--porcelain'], { cwd, encoding: 'utf8' }).trim() ? 'has local changes' : 'clean'}`);

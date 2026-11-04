import { test, expect } from '@playwright/test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { releaseStack, currentReleaseImage } from './stack.js';

const exec = promisify(execFile);
const root = fileURLToPath(new URL('../..', import.meta.url));

test('patched runtime bounds baggage, preserves legitimate entries and exports native trace context', async () => {
  const artifact = await currentReleaseImage();
  const temporary = await mkdtemp(path.join(tmpdir(), 'idp-otel-'));
  const name = `idp-otel-${randomUUID().slice(0, 12)}`;
  const tracingImage = `keycloak-idp-release:tracing-${randomUUID().slice(0, 12)}`;
  let container, stack;
  try {
    container = (await exec('docker', ['create', '--name', name, artifact.image])).stdout.trim();
    await exec('docker', ['cp', `${container}:/opt/keycloak/lib/lib/main/.`, temporary],
      { maxBuffer: 2 * 1024 * 1024 });
    const jars = await readdir(temporary);
    const libraries = ['api', 'context', 'common'].map(part => {
      const matches = jars.filter(jar => new RegExp(`^io.opentelemetry.opentelemetry-${part}-[0-9.]+\\.jar$`).test(jar));
      expect(matches, `one runtime ${part} JAR`).toHaveLength(1);
      return path.join(temporary, matches[0]);
    });
    const java = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME, 'bin', process.platform === 'win32' ? 'java.exe' : 'java') : 'java';
    const probe = await exec(java, ['-cp', libraries.join(path.delimiter), 'browser-tests/release-tests/BaggageProbe.java'], { cwd: root });
    console.log(`Runtime baggage regression: ${probe.stdout.trim()}`);
    await exec('docker', ['build', '-f', 'browser-tests/release-tests/Tracing.Dockerfile', '--build-arg',
      `CANDIDATE_IMAGE=${artifact.image}`, '-t', tracingImage, '.'], { cwd: root, timeout: 180_000 });
    stack = await releaseStack({ tracingImage });
    const traceId = randomUUID().replaceAll('-', '');
    const response = await fetch(`${stack.base}/realms/master/.well-known/openid-configuration`, {
      headers: { traceparent: `00-${traceId}-0123456789abcdef-01`, baggage: 'fixture=legitimate' },
    });
    expect(response.status).toBe(200);
    await expect.poll(async () => {
      const script = `fetch('http://127.0.0.1:4318/observed/${traceId}').then(r=>r.json()).then(x=>console.log(x.observed))`;
      return (await stack.compose('exec', '-T', 'collector', 'node', '-e', script)).stdout.trim();
    }, { timeout: 30_000 }).toBe('true');
  } finally {
    try { if (stack) await stack.stop(); } finally {
      if (container) await exec('docker', ['rm', container]);
      if (path.dirname(temporary) !== path.resolve(tmpdir()) || !path.basename(temporary).startsWith('idp-otel-')) {
        throw new Error('Refusing cleanup outside the owned telemetry fixture directory');
      }
      await rm(temporary, { recursive: true, force: true });
      await exec('docker', ['image', 'rm', tracingImage]).catch(() => {});
    }
  }
});

import { execFileSync } from 'node:child_process';

// In CI the index is the checkout; locally it may include intentionally staged builds.
// Also check untracked files: git diff alone misses assets absent from the checkout.
const paths = process.argv.slice(2);
if (!paths.length) {
  console.error('Usage: node scripts/check-generated-bundles.mjs <bundle-directory> [...]');
  process.exit(2);
}
const names = args => execFileSync('git', [...args, '-z', '--', ...paths], { encoding: 'utf8' }).split('\0').filter(Boolean);
const changed = [...new Set([
  ...names(['diff', '--name-only']),
  ...names(['ls-files', '--others', '--exclude-standard']),
])].sort();
if (changed.length) {
  console.log('Generated bundles differ from the checked-out source; rebuild and include all generated files:');
  changed.forEach(name => console.log(name));
  process.exit(1);
}
console.log('Generated bundles match the checked-out source.');

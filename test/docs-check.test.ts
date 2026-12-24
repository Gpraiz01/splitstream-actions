import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { checkFencedExamples, checkRelativeLinks } from '../scripts/check-docs.mjs';
import { SCAN_RULES } from '../src/scanner.js';

const temporaryDirectories: string[] = [];

function tempDirectory(): string {
  const directory = mkdtempSync(join(tmpdir(), 'splitstream-docs-test-'));
  temporaryDirectories.push(directory);
  return directory;
}

afterEach(() => {
  for (const directory of temporaryDirectories.splice(0)) {
    rmSync(directory, { recursive: true, force: true });
  }
});

describe('documentation checks', () => {
  it('checks relative inline and reference links but ignores code and external links', () => {
    const root = tempDirectory();
    mkdirSync(join(root, 'docs'));
    writeFileSync(join(root, 'docs', 'present.md'), '# Present\n');
    writeFileSync(
      join(root, 'README.md'),
      [
        '[valid](docs/present.md#present)',
        '[external](https://example.com/)',
        '[missing](docs/missing.md)',
        '[reference]: docs/also-missing.md',
        '```md',
        '[code sample](not-a-real-file.md)',
        '```',
      ].join('\n'),
    );

    expect(checkRelativeLinks(root)).toEqual([
      "README.md:3: broken relative link 'docs/missing.md'",
      "README.md:4: broken relative link 'docs/also-missing.md'",
    ]);
  });

  it('parses fenced JSON and YAML examples and reports invalid examples', () => {
    const root = tempDirectory();
    writeFileSync(
      join(root, 'README.md'),
      [
        '```json',
        '{"valid": true}',
        '```',
        '~~~yaml',
        'valid: true',
        '~~~',
        '```json',
        '{"invalid": }',
        '```',
        '```yml',
        'invalid: [',
        '```',
        '```typescript',
        'not parsed as YAML: [',
        '```',
        '~~~json',
        '{"stillOpen": true}',
      ].join('\n'),
    );

    const errors = checkFencedExamples(root);
    expect(errors).toHaveLength(3);
    expect(errors[0]).toContain('README.md:7: invalid JSON example');
    expect(errors[1]).toContain('README.md:10: invalid YAML example');
    expect(errors[2]).toBe('README.md:16: unclosed JSON fenced example');
  });
});

describe('Merkle golden fixture regeneration docs (#112)', () => {
  const contributing = readFileSync('CONTRIBUTING.md', 'utf8');
  const developerGuide = readFileSync('docs/developer-guide.md', 'utf8');
  const fixture = JSON.parse(readFileSync('test/fixtures/merkle.golden.json', 'utf8')) as {
    $comment: string;
  };

  it('documents regeneration on both the Rust and TypeScript sides in one commit', () => {
    expect(contributing).toContain('### Regenerating the fixture (TS + Rust, one commit)');
    expect(contributing).toContain('contracts/vault/src/test.rs');
    expect(contributing).toContain('cargo test --workspace print_golden_fixture_values -- --nocapture');
    expect(contributing).toContain('src/merkle.ts');
    expect(contributing).toContain('node --input-type=module');
    expect(contributing).toContain('**one commit**');
    for (const field of ['leaf.leafPayloadHex', 'leaf.leafHex', 'tree3.rootHex', 'tree4.rootHex']) {
      expect(contributing).toContain(field);
    }
    expect(contributing).toContain('GOLDEN3_ROOT');
    expect(contributing).toContain('GOLDEN4_ROOT');
  });

  it('links the fixture comment and developer guide to the procedure', () => {
    expect(fixture.$comment).toContain("CONTRIBUTING.md 'Regenerating the fixture'");
    expect(developerGuide).toContain('../CONTRIBUTING.md#regenerating-the-fixture');
  });
});

describe('malware scanner docs (#50)', () => {
  it('documents every SCAN_RULES id and severity', () => {
    const page = readFileSync('docs/malware-scanner.md', 'utf8');
    for (const rule of SCAN_RULES) {
      expect(page, rule.id).toContain(rule.id);
      expect(page, rule.id).toContain(rule.severity);
    }
    for (const extra of [
      'high-entropy-string',
      'npmrc-unknown-registry',
      'scan-limit',
      'scan-timeout',
      'archive-limit',
      'invalid-suppression',
      'suppressed',
    ]) {
      expect(page, extra).toContain(extra);
    }
  });
});

import { describe, expect, it } from 'vitest';
import { isTestPath } from '../../src/fs/files.js';

describe('test-only module paths', () => {
  it('treats testing helpers and fakes as test code', () => {
    for (const p of [
      'packages/object-store-s3/src/testing.ts',
      'src/testing.js',
      'lib/testing.mjs',
      'src/test-utils.ts',
      'src/test-helpers.tsx',
      'src/testUtils.ts',
      'src/test-utils/render.tsx',
      'src/testutils/fake-db.ts',
    ])
      expect(isTestPath(p), p).toBe(true);
  });

  it('leaves production files that merely mention testing alone', () => {
    for (const p of [
      'src/attesting.ts',
      'src/testing-library-adapter.ts',
      'src/ab-testing.ts',
      'src/contest.ts',
    ])
      expect(isTestPath(p), p).toBe(false);
  });
});

import { expect, it } from 'vitest';
import { parseYamlDocuments } from '../../src/gitops/yaml.js';

it('reads a sequence indented at the same level as its parent key', () => {
  const { documents, errors } = parseYamlDocuments('a:\n- b: 1\n  c:\n  - x\n- d\ne: 2\n');
  expect(errors).toEqual([]);
  expect(documents[0]?.value).toEqual({ a: [{ b: 1, c: ['x'] }, 'd'], e: 2 });
});

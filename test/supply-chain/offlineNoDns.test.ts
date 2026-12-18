import { expect, it, vi } from 'vitest';
import { lint } from '../../src/lint.js';
import { OfflineAuditBundler } from '../../src/supply-chain/offlineBundler.js';

const resolveMx = vi.hoisted(() => vi.fn(async () => [{ exchange: 'mx', priority: 1 }]));
vi.mock('node:dns/promises', () => ({ resolveMx, default: { resolveMx } }));

const toml = '[DOCUMENTATION]\nORG_OFFICIAL_EMAIL="ops@anchor.example"\n';

it('never starts the MX lookup that a --check-network lint performs in the background', async () => {
  const config = '{"rules":{"general/email-domain-no-mx":"error"}}';
  const bundler = new OfflineAuditBundler();
  await bundler.run(bundler.pack({ toml, config }).bytes);
  await new Promise((done) => setTimeout(done, 50));
  expect(resolveMx).not.toHaveBeenCalled();

  // Proves the assertion above can fail.
  lint(toml, { checkNetwork: true });
  await vi.waitFor(() => expect(resolveMx).toHaveBeenCalledWith('anchor.example'));
});

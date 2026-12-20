import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  escapeHclString,
  extractHostingInfo,
  TerraformHclGenerator,
  validateHclSyntax,
} from '../src/generators/terraformHcl.js';
import { IacDeploymentValidator } from '../src/gitops/iacValidator.js';

const SAMPLE_TOML = `
NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
WEB_AUTH_ENDPOINT = "https://auth.stellar-anchor.example/auth"
TRANSFER_SERVER = "https://api.stellar-anchor.example/sep6"
TRANSFER_SERVER_SEP0024 = "https://sep24.stellar-anchor.example/sep24"

[DOCUMENTATION]
ORG_NAME = "Example Anchor"
ORG_URL = "https://stellar-anchor.example"

[[CURRENCIES]]
code = "USDC"
issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
image = "https://cdn.stellar-anchor.example/assets/usdc.png"

[[CURRENCIES]]
code = "EURC"
issuer = "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2"
image = "https://cdn.stellar-anchor.example/assets/eurc.svg"
toml = "https://assets.stellar-anchor.example/.well-known/stellar.toml"
`;

describe('TerraformHclGenerator', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function writeTempTf(hcl: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tf-hcl-test-'));
    tempDirs.push(dir);
    const filePath = path.join(dir, 'main.tf');
    fs.writeFileSync(filePath, hcl, 'utf8');
    return filePath;
  }

  it('escapes HCL strings and prevents template injection', () => {
    expect(escapeHclString('hello "world" ${var.secret} %{if true}')).toBe(
      'hello \\"world\\" $${var.secret} %%{if true}',
    );
    expect(escapeHclString('a\\b\nc\rd\te')).toBe('a\\\\b\\nc\\rd\\te');
  });

  it('extracts primary domain, subdomains, and asset image paths from stellar.toml', () => {
    const gen = new TerraformHclGenerator();
    const result = gen.generateFromToml(SAMPLE_TOML, { provider: 'aws' });

    expect(result.hostingInfo.primaryDomain).toBe('stellar-anchor.example');
    expect(result.hostingInfo.subdomains).toEqual([
      'api.stellar-anchor.example',
      'assets.stellar-anchor.example',
      'auth.stellar-anchor.example',
      'cdn.stellar-anchor.example',
      'sep24.stellar-anchor.example',
    ]);
    expect(result.hostingInfo.assetImagePaths).toEqual(['/assets/eurc.svg', '/assets/usdc.png']);
    expect(result.hostingInfo.hasSepEndpoints).toBe(true);
  });

  it('generates hardened AWS HCL with OAC, SSE, CORS, HSTS, Route53 and passes IacDeploymentValidator', () => {
    const gen = new TerraformHclGenerator();
    const result = gen.generateFromToml(SAMPLE_TOML, { provider: 'aws' });

    expect(result.sanityCheck.valid).toBe(true);
    expect(result.sanityCheck.errors).toEqual([]);
    expect(result.hcl).toContain('aws_s3_bucket');
    expect(result.hcl).toContain('aws_s3_bucket_public_access_block');
    expect(result.hcl).toContain('block_public_acls       = true');
    expect(result.hcl).toContain('aws_s3_bucket_server_side_encryption_configuration');
    expect(result.hcl).toContain('aws_cloudfront_origin_access_control');
    expect(result.hcl).toContain('aws_cloudfront_response_headers_policy');
    expect(result.hcl).toContain('Access-Control-Allow-Origin');
    expect(result.hcl).toContain('strict_transport_security');
    expect(result.hcl).toContain('content_type = "text/plain; charset=utf-8"');
    expect(result.hcl).toContain('aws_route53_record');
    expect(result.hcl).not.toContain('acl = "public-read"');

    const tfPath = writeTempTf(result.hcl);
    const validator = new IacDeploymentValidator();
    const audit = validator.audit(tfPath);
    expect(audit.valid).toBe(true);
    expect(audit.issues).toEqual([]);
  });

  it('generates Cloudflare HCL with Pages, Transform Rules, CAA/TXT and passes IacDeploymentValidator', () => {
    const gen = new TerraformHclGenerator();
    const result = gen.generateFromToml(SAMPLE_TOML, { provider: 'cloudflare' });

    expect(result.sanityCheck.valid).toBe(true);
    expect(result.hcl).toContain('cloudflare_pages_project');
    expect(result.hcl).toContain('cloudflare_ruleset');
    expect(result.hcl).toContain('Access-Control-Allow-Origin');
    expect(result.hcl).toContain('text/plain; charset=utf-8');
    expect(result.hcl).toContain('Strict-Transport-Security');
    expect(result.hcl).toContain('type    = "CAA"');
    expect(result.hcl).toContain('type    = "TXT"');

    const tfPath = writeTempTf(result.hcl);
    const validator = new IacDeploymentValidator();
    const audit = validator.audit(tfPath);
    expect(audit.valid).toBe(true);
    expect(audit.issues).toEqual([]);
  });

  it('generates GCP HCL with Cloud Storage, Cloud CDN backend, CORS JSON and passes IacDeploymentValidator', () => {
    const gen = new TerraformHclGenerator();
    const result = gen.generateFromToml(SAMPLE_TOML, { provider: 'gcp' });

    expect(result.sanityCheck.valid).toBe(true);
    expect(result.hcl).toContain('google_storage_bucket');
    expect(result.hcl).toContain('uniform_bucket_level_access = true');
    expect(result.hcl).toContain('google_compute_backend_bucket');
    expect(result.hcl).toContain('enable_cdn  = true');
    expect(result.hcl).toContain('Access-Control-Allow-Origin: *');
    expect(result.corsPolicyJson).toBeDefined();
    expect(JSON.parse(result.corsPolicyJson!)).toHaveLength(1);

    const tfPath = writeTempTf(result.hcl);
    const validator = new IacDeploymentValidator();
    const audit = validator.audit(tfPath);
    expect(audit.valid).toBe(true);
    expect(audit.issues).toEqual([]);
  });

  it('handles minimal TOML without URLs, invalid URLs, and numeric domain prefixes', () => {
    const info = extractHostingInfo(
      {
        TRANSFER_SERVER: 'not-a-valid-url',
        CURRENCIES: [null, { image: 'also-invalid' }],
      },
      '123.anchor.io',
    );
    expect(info.primaryDomain).toBe('123.anchor.io');
    expect(info.subdomains).toEqual([]);
    expect(info.assetImagePaths).toEqual([]);

    const gen = new TerraformHclGenerator();
    const result = gen.generateFromDocument({}, { provider: 'aws', resourcePrefix: '123-test' });
    expect(result.sanityCheck.valid).toBe(true);
    expect(result.hostingInfo.primaryDomain).toBe('anchor.example.com');
    expect(result.hcl).toContain('anchor_123_test_toml');

    const fallbackPrefix = gen.generateFromDocument({}, { provider: 'aws', resourcePrefix: '!!!' });
    expect(fallbackPrefix.hcl).toContain('stellar_anchor_toml');
  });

  it('derives root domain when ORG_URL is absent', () => {
    const info = extractHostingInfo({
      WEB_AUTH_ENDPOINT: 'https://auth.multi.anchor.org/auth',
    });
    expect(info.primaryDomain).toBe('anchor.org');
    expect(info.subdomains).toEqual(['auth.multi.anchor.org']);
  });

  it('detects HCL syntax errors in validateHclSyntax', () => {
    expect(validateHclSyntax('variable "a" { default = "ok" }').valid).toBe(true);
    expect(validateHclSyntax('resource "a" "b" {').valid).toBe(false);
    expect(validateHclSyntax('}').valid).toBe(false);
    expect(validateHclSyntax('x = [1, 2').valid).toBe(false);
    expect(validateHclSyntax(']').valid).toBe(false);
    expect(validateHclSyntax('x = "unterminated').valid).toBe(false);
    expect(validateHclSyntax('# comment without newline').valid).toBe(true);
    const undeclared = validateHclSyntax('output "x" { value = var.missing_var }');
    expect(undeclared.valid).toBe(false);
    expect(undeclared.errors[0]).toContain('var.missing_var');
  });
});

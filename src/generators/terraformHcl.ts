import { parse } from 'smol-toml';

export type TerraformCloudProvider = 'aws' | 'cloudflare' | 'gcp';

export interface TerraformHclOptions {
  provider: TerraformCloudProvider;
  /** Override primary domain if not present in stellar.toml */
  domain?: string;
  /** Optional resource name prefix (defaults to sanitized domain) */
  resourcePrefix?: string;
}

export interface ExtractedTomlHostingInfo {
  primaryDomain: string;
  subdomains: string[];
  assetImagePaths: string[];
  hasSepEndpoints: boolean;
}

export interface HclSanityCheckResult {
  valid: boolean;
  errors: string[];
}

export interface TerraformHclResult {
  provider: TerraformCloudProvider;
  hcl: string;
  hostingInfo: ExtractedTomlHostingInfo;
  sanityCheck: HclSanityCheckResult;
  corsPolicyJson?: string;
}

/**
 * Safely escape a string for embedding inside an HCL double-quoted string literal.
 * Prevents template interpolation injection (`${...}` and `%{...}`).
 */
export function escapeHclString(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t')
    .replace(/\$\{/g, () => '$${')
    .replace(/%\{/g, () => '%%{');
}

function sanitizeIdentifier(input: string): string {
  const cleaned = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!cleaned) return 'stellar_anchor';
  return /^[a-z]/.test(cleaned) ? cleaned : `anchor_${cleaned}`;
}

function extractHostname(urlStr: string): string | null {
  try {
    const parsed = new URL(urlStr);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

function extractPathname(urlStr: string): string | null {
  try {
    const parsed = new URL(urlStr);
    return parsed.pathname || null;
  } catch {
    return null;
  }
}

function getRootDomain(hostname: string): string {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 2) return hostname;
  return parts.slice(-2).join('.');
}

const URL_FIELDS = [
  'FEDERATION_SERVER',
  'AUTH_SERVER',
  'TRANSFER_SERVER',
  'TRANSFER_SERVER_SEP0024',
  'KYC_SERVER',
  'WEB_AUTH_ENDPOINT',
  'DIRECT_PAYMENT_SERVER',
  'ANCHOR_QUOTE_SERVER',
  'URI_REQUEST_SIGNING_KEY',
];

export function extractHostingInfo(
  doc: Record<string, unknown>,
  overrideDomain?: string,
): ExtractedTomlHostingInfo {
  const hostnames = new Set<string>();
  const assetImagePaths = new Set<string>();
  let hasSepEndpoints = false;

  const documentation =
    typeof doc.DOCUMENTATION === 'object' && doc.DOCUMENTATION !== null
      ? (doc.DOCUMENTATION as Record<string, unknown>)
      : undefined;

  let orgDomain: string | null = null;
  if (documentation && typeof documentation.ORG_URL === 'string') {
    const host = extractHostname(documentation.ORG_URL);
    if (host) {
      orgDomain = host;
      hostnames.add(host);
    }
  }

  for (const field of URL_FIELDS) {
    const val = doc[field];
    if (typeof val === 'string') {
      const host = extractHostname(val);
      if (host) {
        hasSepEndpoints = true;
        hostnames.add(host);
      }
    }
  }

  const currencies = Array.isArray(doc.CURRENCIES) ? doc.CURRENCIES : [];
  for (const entry of currencies) {
    if (typeof entry !== 'object' || entry === null) continue;
    const currency = entry as Record<string, unknown>;
    if (typeof currency.image === 'string') {
      const host = extractHostname(currency.image);
      if (host) hostnames.add(host);
      const pathname = extractPathname(currency.image);
      if (pathname) assetImagePaths.add(pathname);
    }
    if (typeof currency.toml === 'string') {
      const host = extractHostname(currency.toml);
      if (host) hostnames.add(host);
    }
  }

  const primaryDomain =
    overrideDomain?.trim().toLowerCase() ||
    orgDomain ||
    (hostnames.size > 0 ? getRootDomain(Array.from(hostnames)[0]!) : 'anchor.example.com');

  const subdomains = Array.from(hostnames)
    .filter((h) => h !== primaryDomain)
    .sort();

  return {
    primaryDomain,
    subdomains,
    assetImagePaths: Array.from(assetImagePaths).sort(),
    hasSepEndpoints,
  };
}

/**
 * Validates generated HCL for balanced braces/brackets/quotes and verifies
 * that all `var.<name>` references correspond to declared `variable "<name>"` blocks.
 */
export function validateHclSyntax(hcl: string): HclSanityCheckResult {
  const errors: string[] = [];
  let braceDepth = 0;
  let bracketDepth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < hcl.length; i++) {
    const ch = hcl[i]!;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '#') {
      const nextNewline = hcl.indexOf('\n', i);
      if (nextNewline === -1) break;
      i = nextNewline;
      continue;
    }

    if (ch === '"') {
      inString = true;
    } else if (ch === '{') {
      braceDepth++;
    } else if (ch === '}') {
      braceDepth--;
      if (braceDepth < 0) {
        errors.push('Unmatched closing brace "}" in HCL.');
        break;
      }
    } else if (ch === '[') {
      bracketDepth++;
    } else if (ch === ']') {
      bracketDepth--;
      if (bracketDepth < 0) {
        errors.push('Unmatched closing bracket "]" in HCL.');
        break;
      }
    }
  }

  if (inString) errors.push('Unterminated double-quoted string in HCL.');
  if (braceDepth > 0) errors.push(`Unclosed brace "{" in HCL (depth ${braceDepth}).`);
  if (bracketDepth > 0) errors.push(`Unclosed bracket "[" in HCL (depth ${bracketDepth}).`);

  const declaredVars = new Set<string>();
  const varDeclRegex = /^\s*variable\s+"([a-zA-Z0-9_-]+)"\s*\{/gm;
  let match: RegExpExecArray | null;
  while ((match = varDeclRegex.exec(hcl)) !== null) {
    declaredVars.add(match[1]!);
  }

  const varRefRegex = /\bvar\.([a-zA-Z0-9_-]+)/g;
  while ((match = varRefRegex.exec(hcl)) !== null) {
    const ref = match[1]!;
    if (!declaredVars.has(ref)) {
      errors.push(`Undeclared variable reference: var.${ref}`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

export class TerraformHclGenerator {
  public generateFromToml(tomlSource: string, options: TerraformHclOptions): TerraformHclResult {
    const doc = parse(tomlSource) as Record<string, unknown>;
    return this.generateFromDocument(doc, options);
  }

  public generateFromDocument(
    doc: Record<string, unknown>,
    options: TerraformHclOptions,
  ): TerraformHclResult {
    const hostingInfo = extractHostingInfo(doc, options.domain);
    const prefix = sanitizeIdentifier(options.resourcePrefix ?? hostingInfo.primaryDomain);

    let hcl: string;
    let corsPolicyJson: string | undefined;

    switch (options.provider) {
      case 'aws':
        hcl = this.emitAws(hostingInfo, prefix);
        break;
      case 'cloudflare':
        hcl = this.emitCloudflare(hostingInfo, prefix);
        break;
      case 'gcp': {
        const gcp = this.emitGcp(hostingInfo, prefix);
        hcl = gcp.hcl;
        corsPolicyJson = gcp.corsPolicyJson;
        break;
      }
    }

    const sanityCheck = validateHclSyntax(hcl);
    return {
      provider: options.provider,
      hcl,
      hostingInfo,
      sanityCheck,
      ...(corsPolicyJson ? { corsPolicyJson } : {}),
    };
  }

  private emitCommonVariables(info: ExtractedTomlHostingInfo): string {
    const subdomainsList = info.subdomains.map((s) => `    "${escapeHclString(s)}"`).join(',\n');
    const imagePathsList = info.assetImagePaths
      .map((p) => `    "${escapeHclString(p)}"`)
      .join(',\n');

    return [
      'variable "primary_domain" {',
      '  description = "Primary domain hosting /.well-known/stellar.toml"',
      '  type        = string',
      `  default     = "${escapeHclString(info.primaryDomain)}"`,
      '}',
      '',
      'variable "subdomains" {',
      '  description = "Additional anchor subdomains discovered from stellar.toml"',
      '  type        = list(string)',
      info.subdomains.length > 0
        ? `  default     = [\n${subdomainsList}\n  ]`
        : '  default     = []',
      '}',
      '',
      'variable "asset_image_paths" {',
      '  description = "Asset icon paths referenced in [[CURRENCIES]]"',
      '  type        = list(string)',
      info.assetImagePaths.length > 0
        ? `  default     = [\n${imagePathsList}\n  ]`
        : '  default     = []',
      '}',
      '',
      'variable "stellar_toml_source_path" {',
      '  description = "Local path to the validated stellar.toml file"',
      '  type        = string',
      '  default     = "stellar.toml"',
      '}',
    ].join('\n');
  }

  private emitAws(info: ExtractedTomlHostingInfo, prefix: string): string {
    const commonVars = this.emitCommonVariables(info);
    return [
      '# Generated by stellar-toml-lint (provider: aws)',
      '# Hardened SEP-1 hosting: Private S3 + CloudFront OAC + CORS + HSTS + Route53',
      '',
      'terraform {',
      '  required_version = ">= 1.5.0"',
      '  required_providers {',
      '    aws = {',
      '      source  = "hashicorp/aws"',
      '      version = "~> 5.0"',
      '    }',
      '  }',
      '}',
      '',
      commonVars,
      '',
      'variable "route53_zone_id" {',
      '  description = "Route53 hosted zone ID for the anchor domain"',
      '  type        = string',
      '}',
      '',
      'variable "acm_certificate_arn" {',
      '  description = "ACM certificate ARN in us-east-1 for CloudFront"',
      '  type        = string',
      '}',
      '',
      'variable "waf_web_acl_id" {',
      '  description = "AWS WAFv2 Web ACL ARN attached to CloudFront"',
      '  type        = string',
      '  default     = ""',
      '}',
      '',
      `resource "aws_s3_bucket" "${prefix}_toml" {`,
      '  bucket = "${var.primary_domain}-stellar-toml"',
      '}',
      '',
      `resource "aws_s3_bucket_public_access_block" "${prefix}_toml" {`,
      `  bucket                  = aws_s3_bucket.${prefix}_toml.id`,
      '  block_public_acls       = true',
      '  block_public_policy     = true',
      '  ignore_public_acls      = true',
      '  restrict_public_buckets = true',
      '}',
      '',
      `resource "aws_s3_bucket_server_side_encryption_configuration" "${prefix}_toml" {`,
      `  bucket = aws_s3_bucket.${prefix}_toml.id`,
      '  rule {',
      '    apply_server_side_encryption_by_default {',
      '      sse_algorithm = "AES256"',
      '    }',
      '  }',
      '}',
      '',
      `resource "aws_s3_object" "${prefix}_stellar_toml" {`,
      `  bucket       = aws_s3_bucket.${prefix}_toml.id`,
      '  key          = ".well-known/stellar.toml"',
      '  source       = var.stellar_toml_source_path',
      '  content_type = "text/plain; charset=utf-8"',
      '  etag         = filemd5(var.stellar_toml_source_path)',
      '}',
      '',
      `resource "aws_cloudfront_origin_access_control" "${prefix}_oac" {`,
      `  name                              = "${prefix}-stellar-toml-oac"`,
      '  description                       = "OAC for private stellar.toml S3 origin"',
      '  origin_access_control_origin_type = "s3"',
      '  signing_behavior                  = "always"',
      '  signing_protocol                  = "sigv4"',
      '}',
      '',
      `resource "aws_cloudfront_response_headers_policy" "${prefix}_sep1_headers" {`,
      `  name    = "${prefix}-sep1-cors-hsts"`,
      '  comment = "SEP-1 Access-Control-Allow-Origin and HSTS headers"',
      '',
      '  cors_config {',
      '    access_control_allow_credentials = false',
      '    access_control_allow_headers {',
      '      items = ["*"]',
      '    }',
      '    access_control_allow_methods {',
      '      items = ["GET", "HEAD", "OPTIONS"]',
      '    }',
      '    access_control_allow_origins {',
      '      items = ["*"]',
      '    }',
      '    origin_override = true',
      '  }',
      '',
      '  security_headers_config {',
      '    strict_transport_security {',
      '      access_control_max_age_sec = 31536000',
      '      include_subdomains         = true',
      '      preload                    = true',
      '      override                   = true',
      '    }',
      '    content_type_options {',
      '      override = true',
      '    }',
      '  }',
      '}',
      '',
      `resource "aws_cloudfront_distribution" "${prefix}_cdn" {`,
      '  enabled             = true',
      '  is_ipv6_enabled     = true',
      '  aliases             = [var.primary_domain]',
      '  web_acl_id          = var.waf_web_acl_id',
      '',
      '  origin {',
      `    domain_name              = aws_s3_bucket.${prefix}_toml.bucket_regional_domain_name`,
      `    origin_id                = "${prefix}-s3-origin"`,
      `    origin_access_control_id = aws_cloudfront_origin_access_control.${prefix}_oac.id`,
      '  }',
      '',
      '  default_cache_behavior {',
      `    target_origin_id           = "${prefix}-s3-origin"`,
      '    viewer_protocol_policy     = "redirect-to-https"',
      '    allowed_methods            = ["GET", "HEAD", "OPTIONS"]',
      '    cached_methods             = ["GET", "HEAD", "OPTIONS"]',
      `    response_headers_policy_id = aws_cloudfront_response_headers_policy.${prefix}_sep1_headers.id`,
      '    compress                   = true',
      '  }',
      '',
      '  restrictions {',
      '    geo_restriction {',
      '      restriction_type = "none"',
      '    }',
      '  }',
      '',
      '  viewer_certificate {',
      '    acm_certificate_arn      = var.acm_certificate_arn',
      '    ssl_support_method       = "sni-only"',
      '    minimum_protocol_version = "TLSv1.2_2021"',
      '  }',
      '}',
      '',
      `data "aws_iam_policy_document" "${prefix}_oac_policy" {`,
      '  statement {',
      '    actions   = ["s3:GetObject"]',
      `    resources = ["\${aws_s3_bucket.${prefix}_toml.arn}/.well-known/stellar.toml"]`,
      '    principals {',
      '      type        = "Service"',
      '      identifiers = ["cloudfront.amazonaws.com"]',
      '    }',
      '    condition {',
      '      test     = "StringEquals"',
      '      variable = "AWS:SourceArn"',
      `      values   = [aws_cloudfront_distribution.${prefix}_cdn.arn]`,
      '    }',
      '  }',
      '}',
      '',
      `resource "aws_s3_bucket_policy" "${prefix}_toml" {`,
      `  bucket = aws_s3_bucket.${prefix}_toml.id`,
      `  policy = data.aws_iam_policy_document.${prefix}_oac_policy.json`,
      '}',
      '',
      `resource "aws_route53_record" "${prefix}_alias" {`,
      '  zone_id = var.route53_zone_id',
      '  name    = var.primary_domain',
      '  type    = "A"',
      '  alias {',
      `    name                   = aws_cloudfront_distribution.${prefix}_cdn.domain_name`,
      `    zone_id                = aws_cloudfront_distribution.${prefix}_cdn.hosted_zone_id`,
      '    evaluate_target_health = false',
      '  }',
      '}',
      '',
      `resource "aws_route53_record" "${prefix}_caa" {`,
      '  zone_id = var.route53_zone_id',
      '  name    = var.primary_domain',
      '  type    = "CAA"',
      '  ttl     = 300',
      '  records = ["0 issue \\"amazon.com\\""]',
      '}',
      '',
      `output "stellar_toml_url" {`,
      '  description = "Public HTTPS URL for /.well-known/stellar.toml"',
      '  value       = "https://${var.primary_domain}/.well-known/stellar.toml"',
      '}',
      '',
      `output "cloudfront_distribution_id" {`,
      `  value = aws_cloudfront_distribution.${prefix}_cdn.id`,
      '}',
      '',
      `output "discovered_subdomains" {`,
      '  value = var.subdomains',
      '}',
      '',
      `output "asset_image_paths" {`,
      '  value = var.asset_image_paths',
      '}',
      '',
    ].join('\n');
  }

  private emitCloudflare(info: ExtractedTomlHostingInfo, prefix: string): string {
    const commonVars = this.emitCommonVariables(info);
    return [
      '# Generated by stellar-toml-lint (provider: cloudflare)',
      '# Hardened SEP-1 hosting: Cloudflare Pages + Transform Rules (CORS/HSTS) + DNS CAA/TXT',
      '',
      'terraform {',
      '  required_version = ">= 1.5.0"',
      '  required_providers {',
      '    cloudflare = {',
      '      source  = "cloudflare/cloudflare"',
      '      version = "~> 4.0"',
      '    }',
      '  }',
      '}',
      '',
      commonVars,
      '',
      'variable "cloudflare_account_id" {',
      '  description = "Cloudflare Account ID"',
      '  type        = string',
      '}',
      '',
      'variable "cloudflare_zone_id" {',
      '  description = "Cloudflare DNS Zone ID for the anchor domain"',
      '  type        = string',
      '}',
      '',
      `resource "cloudflare_pages_project" "${prefix}_pages" {`,
      '  account_id        = var.cloudflare_account_id',
      `  name              = "${prefix}-stellar-toml"`,
      '  production_branch = "main"',
      '}',
      '',
      `resource "cloudflare_pages_domain" "${prefix}_domain" {`,
      '  account_id   = var.cloudflare_account_id',
      `  project_name = cloudflare_pages_project.${prefix}_pages.name`,
      '  domain       = var.primary_domain',
      '}',
      '',
      `resource "cloudflare_ruleset" "${prefix}_sep1_headers" {`,
      '  zone_id     = var.cloudflare_zone_id',
      '  name        = "SEP-1 stellar.toml CORS and HSTS headers"',
      '  description = "Enforces Access-Control-Allow-Origin, Content-Type, and HSTS on /.well-known/stellar.toml"',
      '  kind        = "zone"',
      '  phase       = "http_response_headers_transform"',
      '',
      '  rules {',
      '    action      = "rewrite"',
      '    expression  = "(http.request.uri.path eq \\"/.well-known/stellar.toml\\")"',
      '    description = "Apply SEP-1 headers to stellar.toml"',
      '    enabled     = true',
      '',
      '    action_parameters {',
      '      headers {',
      '        name      = "Access-Control-Allow-Origin"',
      '        operation = "set"',
      '        value     = "*"',
      '      }',
      '      headers {',
      '        name      = "Content-Type"',
      '        operation = "set"',
      '        value     = "text/plain; charset=utf-8"',
      '      }',
      '      headers {',
      '        name      = "Strict-Transport-Security"',
      '        operation = "set"',
      '        value     = "max-age=31536000; includeSubDomains; preload"',
      '      }',
      '    }',
      '  }',
      '}',
      '',
      `resource "cloudflare_record" "${prefix}_caa" {`,
      '  zone_id = var.cloudflare_zone_id',
      '  name    = var.primary_domain',
      '  type    = "CAA"',
      '  ttl     = 300',
      '  data {',
      '    flags = "0"',
      '    tag   = "issue"',
      '    value = "letsencrypt.org"',
      '  }',
      '}',
      '',
      `resource "cloudflare_record" "${prefix}_txt" {`,
      '  zone_id = var.cloudflare_zone_id',
      '  name    = "_stellar.${var.primary_domain}"',
      '  type    = "TXT"',
      '  ttl     = 300',
      '  content = "v=sep1; domain=${var.primary_domain}"',
      '}',
      '',
      'output "stellar_toml_url" {',
      '  description = "Public HTTPS URL for /.well-known/stellar.toml"',
      '  value       = "https://${var.primary_domain}/.well-known/stellar.toml"',
      '}',
      '',
      'output "discovered_subdomains" {',
      '  value = var.subdomains',
      '}',
      '',
      'output "asset_image_paths" {',
      '  value = var.asset_image_paths',
      '}',
      '',
    ].join('\n');
  }

  private emitGcp(
    info: ExtractedTomlHostingInfo,
    prefix: string,
  ): { hcl: string; corsPolicyJson: string } {
    const commonVars = this.emitCommonVariables(info);
    const corsPolicyJson = JSON.stringify(
      [
        {
          origin: ['*'],
          method: ['GET', 'HEAD', 'OPTIONS'],
          responseHeader: ['Content-Type', 'Access-Control-Allow-Origin'],
          maxAgeSeconds: 3600,
        },
      ],
      null,
      2,
    );

    const hcl = [
      '# Generated by stellar-toml-lint (provider: gcp)',
      '# Hardened SEP-1 hosting: Cloud Storage + Cloud CDN Backend + CORS Policy',
      '',
      'terraform {',
      '  required_version = ">= 1.5.0"',
      '  required_providers {',
      '    google = {',
      '      source  = "hashicorp/google"',
      '      version = "~> 5.0"',
      '    }',
      '  }',
      '}',
      '',
      commonVars,
      '',
      'variable "gcp_project_id" {',
      '  description = "GCP Project ID"',
      '  type        = string',
      '}',
      '',
      'variable "gcp_region" {',
      '  description = "GCP Bucket location"',
      '  type        = string',
      '  default     = "US"',
      '}',
      '',
      `resource "google_storage_bucket" "${prefix}_toml" {`,
      '  name                        = "${var.primary_domain}-stellar-toml"',
      '  project                     = var.gcp_project_id',
      '  location                    = var.gcp_region',
      '  uniform_bucket_level_access = true',
      '  public_access_prevention    = "enforced"',
      '',
      '  cors {',
      '    origin          = ["*"]',
      '    method          = ["GET", "HEAD", "OPTIONS"]',
      '    response_header = ["Content-Type", "Access-Control-Allow-Origin"]',
      '    max_age_seconds = 3600',
      '  }',
      '}',
      '',
      `resource "google_storage_bucket_object" "${prefix}_stellar_toml" {`,
      `  bucket       = google_storage_bucket.${prefix}_toml.name`,
      '  name         = ".well-known/stellar.toml"',
      '  source       = var.stellar_toml_source_path',
      '  content_type = "text/plain; charset=utf-8"',
      '}',
      '',
      `resource "google_compute_backend_bucket" "${prefix}_cdn" {`,
      '  project     = var.gcp_project_id',
      `  name        = "${prefix}-stellar-toml-backend"`,
      `  bucket_name = google_storage_bucket.${prefix}_toml.name`,
      '  enable_cdn  = true',
      '',
      '  custom_response_headers = [',
      '    "Access-Control-Allow-Origin: *",',
      '    "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"',
      '  ]',
      '}',
      '',
      'output "stellar_toml_url" {',
      '  description = "Public HTTPS URL for /.well-known/stellar.toml"',
      '  value       = "https://${var.primary_domain}/.well-known/stellar.toml"',
      '}',
      '',
      'output "backend_bucket_self_link" {',
      `  value = google_compute_backend_bucket.${prefix}_cdn.self_link`,
      '}',
      '',
      'output "discovered_subdomains" {',
      '  value = var.subdomains',
      '}',
      '',
      'output "asset_image_paths" {',
      '  value = var.asset_image_paths',
      '}',
      '',
    ].join('\n');

    return { hcl, corsPolicyJson };
  }
}

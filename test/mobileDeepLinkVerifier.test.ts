import { describe, expect, it } from 'vitest';
import {
  APPLE_AASA_MAX_BYTES,
  MobileDeepLinkVerifier,
  type DeepLinkFetchFn,
  type DeepLinkFetchResponse,
} from '../src/network/mobileDeepLinkVerifier.js';

const VALID_SHA256 =
  '14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5';

const VALID_ASSETLINKS = JSON.stringify([
  {
    relation: ['delegate_permission/common.handle_all_urls'],
    target: {
      namespace: 'android_app',
      package_name: 'com.stellar.wallet',
      sha256_cert_fingerprints: [VALID_SHA256],
    },
  },
]);

const VALID_AASA = JSON.stringify({
  applinks: {
    details: [
      {
        appID: 'ABCDE12345.com.stellar.wallet',
        paths: ['/sep24/callback/*', '/sep7/*'],
      },
    ],
  },
});

function mockResponse(
  status: number,
  body: string,
  contentType = 'application/json',
): DeepLinkFetchResponse {
  return {
    status,
    headers: {
      get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null),
    },
    text: async () => body,
  };
}

describe('MobileDeepLinkVerifier', () => {
  it('passes for valid assetlinks.json and apple-app-site-association configs', async () => {
    const fetchFn: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, VALID_ASSETLINKS);
      return mockResponse(200, VALID_AASA);
    };

    const verifier = new MobileDeepLinkVerifier({
      fetchFn,
      expectedCallbackPaths: ['/sep24/callback/tx1', '/sep7/pay'],
    });
    const result = await verifier.verify('https://anchor.example.com/');

    expect(result.domain).toBe('anchor.example.com');
    expect(result.valid).toBe(true);
    expect(result.android.valid).toBe(true);
    expect(result.android.packages).toEqual(['com.stellar.wallet']);
    expect(result.ios.valid).toBe(true);
    expect(result.ios.appIds).toEqual(['ABCDE12345.com.stellar.wallet']);
    expect(result.diagnostics).toEqual([]);
  });

  it('fails when AASA returns an HTTP 301 redirect or wrong Content-Type or exceeds 128KB', async () => {
    const redirectFetch: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, VALID_ASSETLINKS);
      return mockResponse(301, '');
    };

    const redirectRes = await new MobileDeepLinkVerifier({ fetchFn: redirectFetch }).verify(
      'anchor.example.com',
    );
    expect(redirectRes.valid).toBe(false);
    expect(redirectRes.ios.valid).toBe(false);
    expect(redirectRes.diagnostics.some((d) => d.code === 'ios/redirect-forbidden')).toBe(true);

    const oversizedBody = JSON.stringify({
      applinks: {
        details: [
          {
            appIDs: ['ABCDE12345.com.stellar.wallet'],
            components: [{ '/': '/sep24/*' }],
            padding: 'x'.repeat(APPLE_AASA_MAX_BYTES + 100),
          },
        ],
      },
    });
    const oversizedFetch: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, VALID_ASSETLINKS);
      return mockResponse(200, oversizedBody, 'text/plain');
    };

    const oversizedRes = await new MobileDeepLinkVerifier({ fetchFn: oversizedFetch }).verify(
      'anchor.example.com',
    );
    expect(oversizedRes.valid).toBe(false);
    expect(oversizedRes.diagnostics.some((d) => d.code === 'ios/invalid-content-type')).toBe(true);
    expect(oversizedRes.diagnostics.some((d) => d.code === 'ios/file-too-large')).toBe(true);
  });

  it('reports Android schema, package name, relation, and SHA-256 fingerprint errors', async () => {
    const badAndroid = JSON.stringify([
      null,
      {
        relation: ['wrong/relation'],
        target: {
          namespace: 'web',
        },
      },
      {
        relation: ['delegate_permission/common.handle_all_urls'],
        target: {
          namespace: 'android_app',
          package_name: 'invalid_pkg',
          sha256_cert_fingerprints: ['NOT:A:VALID:FINGERPRINT'],
        },
      },
      {
        relation: ['delegate_permission/common.handle_all_urls'],
        target: {
          namespace: 'android_app',
          package_name: 'com.valid.app',
          sha256_cert_fingerprints: [],
        },
      },
    ]);

    const fetchFn: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, badAndroid);
      return mockResponse(200, VALID_AASA);
    };

    const res = await new MobileDeepLinkVerifier({ fetchFn }).verify('anchor.example.com');
    expect(res.android.valid).toBe(false);
    const codes = res.diagnostics.map((d) => d.code);
    expect(codes).toContain('android/invalid-entry');
    expect(codes).toContain('android/missing-relation');
    expect(codes).toContain('android/invalid-target');
    expect(codes).toContain('android/invalid-package-name');
    expect(codes).toContain('android/invalid-fingerprint');
    expect(codes).toContain('android/missing-fingerprints');
  });

  it('reports network errors, non-200 statuses, invalid JSON, and iOS schema errors', async () => {
    const networkFailFetch: DeepLinkFetchFn = async () => {
      throw new Error('ECONNREFUSED');
    };
    const netRes = await new MobileDeepLinkVerifier({ fetchFn: networkFailFetch }).verify(
      'anchor.example.com',
    );
    expect(netRes.diagnostics.map((d) => d.code)).toEqual([
      'android/fetch-failed',
      'ios/fetch-failed',
    ]);

    const statusFailFetch: DeepLinkFetchFn = async () => mockResponse(404, 'Not Found');
    const statusRes = await new MobileDeepLinkVerifier({ fetchFn: statusFailFetch }).verify(
      'anchor.example.com',
    );
    expect(statusRes.diagnostics.map((d) => d.code)).toEqual([
      'android/http-status',
      'ios/http-status',
    ]);

    const badJsonFetch: DeepLinkFetchFn = async () => mockResponse(200, '{not-json');
    const jsonRes = await new MobileDeepLinkVerifier({ fetchFn: badJsonFetch }).verify(
      'anchor.example.com',
    );
    expect(jsonRes.diagnostics.map((d) => d.code)).toEqual([
      'android/invalid-json',
      'ios/invalid-json',
    ]);

    const badIosSchemaFetch: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, '[]');
      return mockResponse(
        200,
        JSON.stringify({
          applinks: {
            details: [null, { appID: 'bad-id' }, { paths: ['/other'] }],
          },
        }),
      );
    };
    const schemaRes = await new MobileDeepLinkVerifier({ fetchFn: badIosSchemaFetch }).verify(
      'anchor.example.com',
    );
    const codes = schemaRes.diagnostics.map((d) => d.code);
    expect(codes).toContain('android/invalid-schema');
    expect(codes).toContain('ios/invalid-detail');
    expect(codes).toContain('ios/invalid-app-id');
    expect(codes).toContain('ios/missing-paths');
    expect(codes).toContain('ios/missing-app-id');
    expect(codes).toContain('deeplink/no-sep-callback-path');
  });

  it('warns on overly permissive wildcards and uncovered expected callback paths', async () => {
    const wildcardAasa = JSON.stringify({
      applinks: {
        details: [
          {
            appID: 'ABCDE12345.com.stellar.wallet',
            paths: ['/*'],
          },
        ],
      },
    });
    const fetchFn: DeepLinkFetchFn = async (url) => {
      if (url.endsWith('assetlinks.json')) return mockResponse(200, VALID_ASSETLINKS);
      return mockResponse(200, wildcardAasa);
    };

    const res = await new MobileDeepLinkVerifier({
      fetchFn,
      expectedCallbackPaths: ['/custom/sep24/return'],
    }).verify('anchor.example.com');
    expect(res.valid).toBe(true); // warnings do not fail validity
    expect(res.diagnostics.some((d) => d.code === 'deeplink/overly-permissive-wildcard')).toBe(
      true,
    );
  });
});

import { deflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  computeDHash,
  decodePng,
  DEFAULT_DHASH_THRESHOLD,
  hammingDistance,
  ICON_CLONE_RULE,
  IconPerceptualHashDetector,
  MAX_ICON_DIMENSION,
  OFFICIAL_ASSET_ICON_CATALOG,
  parseIconCatalog,
  type RgbaImage,
} from '../../src/supply-chain/iconHashDetector.js';

const OFFICIAL_ISSUER = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
const IMPOSTOR_ISSUER = 'GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6S3QI7UH5';

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(data: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of data) crc = (CRC_TABLE[(crc ^ byte) & 0xff] as number) ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type: string, data: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const typeAndData = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(typeAndData));
  return Buffer.concat([length, typeAndData, crc]);
}

function consensusPng(options: {
  width: number;
  height: number;
  bitDepth: number;
  colorType: number;
  rows: Buffer[];
  palette?: Buffer;
  filters?: number[];
}): Buffer {
  const { width, height, bitDepth, colorType, rows, palette, filters } = options;
  const chunks: Buffer[] = [];
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = bitDepth;
  ihdr[9] = colorType;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  chunks.push(chunk('IHDR', ihdr));
  if (palette !== undefined) chunks.push(chunk('PLTE', palette));
  const scanlines: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const filter = filters?.[y] ?? 0;
    scanlines.push(Buffer.from([filter]), rows[y] as Buffer);
  }
  chunks.push(chunk('IDAT', deflateSync(Buffer.concat(scanlines))));
  chunks.push(chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), ...chunks]);
}

function pixelFor(x: number, y: number, size: number, extra = 0): [number, number, number, number] {
  const nx = x / size;
  const ny = y / size;
  const base =
    128 +
    70 * Math.sin((nx + ny) * Math.PI * 2) +
    40 * Math.cos(nx * Math.PI * 3) -
    30 * Math.sin(ny * Math.PI * 4) +
    extra;
  const value = Math.max(0, Math.min(255, Math.round(base)));
  return [
    value,
    Math.max(0, Math.min(255, value - 10)),
    Math.max(0, Math.min(255, value + 5)),
    255,
  ];
}

function rgbaImage(width: number, height: number, extra = 0): RgbaImage {
  const data = new Uint8Array(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const [r, g, b, a] = pixelFor(x, y, width, extra);
      const out = (y * width + x) * 4;
      data[out] = r;
      data[out + 1] = g;
      data[out + 2] = b;
      data[out + 3] = a;
    }
  }
  return { width, height, data };
}

function rgbaPng(width: number, height: number, extra = 0, size = width): Buffer {
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(width * 4);
    for (let x = 0; x < width; x++) {
      const [r, g, b, a] = pixelFor(
        Math.floor((x / width) * size),
        Math.floor((y / height) * size),
        size,
        extra,
      );
      row[x * 4] = r;
      row[x * 4 + 1] = g;
      row[x * 4 + 2] = b;
      row[x * 4 + 3] = a;
    }
    rows.push(row);
  }
  return consensusPng({ width, height, bitDepth: 8, colorType: 6, rows });
}

function rgbPng(width: number, height: number, bitDepth: 8 | 16 = 8): Buffer {
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(width * 3 * (bitDepth / 8));
    for (let x = 0; x < width; x++) {
      const [r, g, b] = pixelFor(x, y, width);
      const offset = x * 3 * (bitDepth / 8);
      if (bitDepth === 8) {
        row[offset] = r;
        row[offset + 1] = g;
        row[offset + 2] = b;
      } else {
        row.writeUInt16BE(r * 257, offset);
        row.writeUInt16BE(g * 257, offset + 2);
        row.writeUInt16BE(b * 257, offset + 4);
      }
    }
    rows.push(row);
  }
  return consensusPng({ width, height, bitDepth, colorType: 2, rows });
}

function greyPng(width: number, height: number, bitDepth: number): Buffer {
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    if (bitDepth >= 8) {
      const row = Buffer.alloc(width * (bitDepth / 8));
      for (let x = 0; x < width; x++) {
        const lum = Math.max(0, Math.min(255, Math.round(128 + 60 * Math.sin((x + y) / 2))));
        if (bitDepth === 8) row[x] = lum;
        else row.writeUInt16BE(lum * 257, x * 2);
      }
      rows.push(row);
    } else {
      const rowBytes = Math.ceil((width * bitDepth) / 8);
      const row = Buffer.alloc(rowBytes);
      for (let x = 0; x < width; x++) {
        const sample = (x + y) % (1 << bitDepth);
        const bitOffset = x * bitDepth;
        row[Math.floor(bitOffset / 8)] =
          (row[Math.floor(bitOffset / 8)] as number) | (sample << (8 - bitDepth - (bitOffset % 8)));
      }
      rows.push(row);
    }
  }
  return consensusPng({ width, height, bitDepth, colorType: 0, rows });
}

function greyAlphaPng(width: number, height: number, bitDepth: 8 | 16): Buffer {
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(width * 2 * (bitDepth / 8));
    for (let x = 0; x < width; x++) {
      const lum = 40 + x * 20;
      const alpha = 100 + y * 20;
      const offset = x * 2 * (bitDepth / 8);
      if (bitDepth === 8) {
        row[offset] = lum;
        row[offset + 1] = alpha;
      } else {
        row.writeUInt16BE(lum * 257, offset);
        row.writeUInt16BE(alpha * 257, offset + 2);
      }
    }
    rows.push(row);
  }
  return consensusPng({ width, height, bitDepth, colorType: 4, rows });
}

function indexedPng(options: {
  width: number;
  height: number;
  bitDepth: 1 | 2 | 4 | 8;
  indices: number[];
  palette?: Buffer;
}): Buffer {
  const { width, height, bitDepth, indices } = options;
  const palette =
    options.palette ??
    Buffer.from([
      255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0, 0, 255, 255, 255, 0, 255, 128, 128, 128, 64, 64,
      64, 255, 128, 0, 255, 0, 128, 0, 128, 255, 128, 0, 255, 192, 192, 192, 32, 32, 32, 255, 255,
      255, 1, 2, 3,
    ]);
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    if (bitDepth === 8) {
      rows.push(Buffer.from(indices.slice(y * width, (y + 1) * width)));
    } else {
      const row = Buffer.alloc(Math.ceil((width * bitDepth) / 8));
      for (let x = 0; x < width; x++) {
        const sample = indices[y * width + x] as number;
        const bitOffset = x * bitDepth;
        row[Math.floor(bitOffset / 8)] =
          (row[Math.floor(bitOffset / 8)] as number) | (sample << (8 - bitDepth - (bitOffset % 8)));
      }
      rows.push(row);
    }
  }
  return consensusPng({ width, height, bitDepth, colorType: 3, rows, palette });
}

function paeth(left: number, up: number, upLeft: number): number {
  const p = left + up - upLeft;
  const pa = Math.abs(p - left);
  const pb = Math.abs(p - up);
  const pc = Math.abs(p - upLeft);
  if (pa <= pb && pa <= pc) return left;
  return pb <= pc ? up : upLeft;
}

function filteredRgbaPng(filter: number, width = 3, height = 3): Buffer {
  const bytesPerPixel = 4;
  const rowBytes = width * bytesPerPixel;
  const rawRows = Array.from({ length: height }, (_, y) =>
    Buffer.from(
      Array.from({ length: rowBytes }, (_, index) => ((y * 53 + index * 29 + 17) % 256) & 0xff),
    ),
  );
  const filteredRows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = rawRows[y] as Buffer;
    const previous = y === 0 ? undefined : (rawRows[y - 1] as Buffer);
    const out = Buffer.alloc(rowBytes);
    for (let x = 0; x < rowBytes; x++) {
      const left = x >= bytesPerPixel ? (row[x - bytesPerPixel] as number) : 0;
      const up = previous === undefined ? 0 : (previous[x] as number);
      const upLeft =
        previous !== undefined && x >= bytesPerPixel ? (previous[x - bytesPerPixel] as number) : 0;
      let predictor = 0;
      if (filter === 1) predictor = left;
      else if (filter === 2) predictor = up;
      else if (filter === 3) predictor = Math.floor((left + up) / 2);
      else if (filter === 4) predictor = paeth(left, up, upLeft);
      out[x] = ((row[x] as number) - predictor) & 0xff;
    }
    filteredRows.push(out);
  }
  const png = consensusPng({
    width,
    height,
    bitDepth: 8,
    colorType: 6,
    rows: filteredRows,
    filters: Array.from({ length: height }, () => filter),
  });
  return png;
}

describe('PNG decoding', () => {
  it('decodes RGBA, RGB, greyscale, grey+alpha and indexed images', () => {
    const rgba = decodePng(rgbaPng(4, 4));
    expect(rgba.width).toBe(4);
    expect(rgba.height).toBe(4);
    expect(Array.from(rgba.data.subarray(0, 4))).toEqual([...pixelFor(0, 0, 4)]);

    const rgb8 = decodePng(rgbPng(3, 2, 8));
    expect(Array.from(rgb8.data.subarray(0, 4))).toEqual([...pixelFor(0, 0, 3).slice(0, 3), 255]);
    const rgb16 = decodePng(rgbPng(3, 2, 16));
    expect(rgb16.data[0]).toBe(pixelFor(0, 0, 3)[0]);

    for (const depth of [1, 2, 4, 8, 16]) {
      const decoded = decodePng(greyPng(3, 2, depth));
      expect(decoded.width).toBe(3);
      expect(decoded.height).toBe(2);
      expect(decoded.data[3]).toBe(255);
    }
    const grey8 = decodePng(greyPng(2, 1, 8));
    expect(grey8.data[0]).toBe(grey8.data[1]);
    const grey16 = decodePng(greyPng(2, 1, 16));
    expect(grey16.data[0]).toBe(grey16.data[1]);
    const grey1 = decodePng(greyPng(2, 1, 1));
    expect([grey1.data[0], grey1.data[4]]).toEqual([0, 255]);
    const grey2 = decodePng(greyPng(2, 1, 2));
    expect([grey2.data[0], grey2.data[4]]).toEqual([0, 85]);
    const grey4 = decodePng(greyPng(2, 1, 4));
    expect([grey4.data[0], grey4.data[4]]).toEqual([0, 17]);

    const ga8 = decodePng(greyAlphaPng(2, 2, 8));
    expect(Array.from(ga8.data.subarray(0, 4))).toEqual([40, 40, 40, 100]);
    const ga16 = decodePng(greyAlphaPng(2, 2, 16));
    expect(ga16.data[3]).toBe(100);

    const indexed8 = indexedPng({
      width: 4,
      height: 2,
      bitDepth: 8,
      indices: [0, 1, 2, 3, 4, 5, 0, 1],
    });
    const decodedIndexed8 = decodePng(indexed8);
    expect(Array.from(decodedIndexed8.data.subarray(0, 8))).toEqual([
      255, 0, 0, 255, 0, 255, 0, 255,
    ]);
    for (const depth of [1, 2, 4] as const) {
      const count = depth === 1 ? 8 : 4;
      const indices = Array.from({ length: count * 2 }, (_, index) => index % (1 << depth));
      const decoded = decodePng(indexedPng({ width: count, height: 2, bitDepth: depth, indices }));
      expect(decoded.width).toBe(count);
      expect(decoded.height).toBe(2);
    }
  });

  it('reverses all five PNG scanline filters', () => {
    for (const filter of [0, 1, 2, 3, 4]) {
      const png = filteredRgbaPng(filter);
      const decoded = decodePng(png);
      expect(decoded.width).toBe(3);
      expect(Array.from(decoded.data.subarray(0, 4))).toEqual([17, 46, 75, 104]);
      expect(Array.from(decoded.data.subarray(24, 28))).toEqual([123, 152, 181, 210]);
    }
  });

  it('exercises every paeth predictor branch through filter 4', () => {
    const previous = Buffer.alloc(36, 0);
    const current1 = Buffer.alloc(36, 0);
    previous[12] = 60;
    previous[16] = 100;
    previous[32] = 200;
    current1[16] = 100;
    // y=0, x=4: left=100, up=0, upLeft=0 -> returns left.
    // y=1, x=4: left=0, up=0, upLeft=100 -> returns upLeft.
    // y=1, x=8: left=0, up=100, upLeft=0 -> returns up.
    const png = consensusPng({
      width: 9,
      height: 2,
      bitDepth: 8,
      colorType: 6,
      rows: [previous, current1],
      filters: [0, 4],
    });
    const decoded = decodePng(png);
    expect(decoded.width).toBe(9);
    expect(decoded.height).toBe(2);
    expect(Buffer.from(decoded.data.subarray(0, 36))).toEqual(previous);
  });

  it('enforces dimension caps and rejects malformed PNG structures', () => {
    const huge = consensusPng({
      width: MAX_ICON_DIMENSION + 1,
      height: 1,
      bitDepth: 8,
      colorType: 0,
      rows: [Buffer.alloc(MAX_ICON_DIMENSION + 1)],
    });
    expect(() => decodePng(huge)).toThrow(/exceed the 2048x2048 cap/);

    const zeroWidth = consensusPng({
      width: 0,
      height: 1,
      bitDepth: 8,
      colorType: 0,
      rows: [Buffer.alloc(0)],
    });
    expect(() => decodePng(zeroWidth)).toThrow('positive');

    const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const makeIhdr = (width: number, height: number, depth: number, colorType: number): Buffer => {
      const header = Buffer.alloc(13);
      header.writeUInt32BE(width, 0);
      header.writeUInt32BE(height, 4);
      header[8] = depth;
      header[9] = colorType;
      return header;
    };
    expect(() => decodePng(Buffer.from('not a png'))).toThrow('PNG signature');
    expect(() => decodePng(Buffer.concat([signature, Buffer.from([0, 0, 0])]))).toThrow(
      'Truncated PNG chunk',
    );

    const valid = rgbaPng(1, 1);
    const truncated = valid.subarray(0, valid.length - 6);
    expect(() => decodePng(truncated)).toThrow(/Truncated PNG/);

    const badColorType = Buffer.from(valid);
    badColorType[25] = 1;
    expect(() => decodePng(badColorType)).toThrow('Unsupported PNG color type');

    const badDepth = Buffer.from(valid);
    badDepth[24] = 7;
    expect(() => decodePng(badDepth)).toThrow('Unsupported PNG bit depth');

    for (const offset of [10, 11, 12]) {
      const badMethod = Buffer.from(valid);
      badMethod[8 + 8 + offset] = 1;
      expect(() => decodePng(badMethod)).toThrow('Unsupported PNG compression');
    }

    const badIhdrLength = Buffer.concat([
      signature,
      chunk('IHDR', Buffer.alloc(12)),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(badIhdrLength)).toThrow('IHDR chunk has an invalid length');

    const ihdr = makeIhdr(1, 1, 8, 0);
    const duplicateIhdr = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IHDR', ihdr),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(duplicateIhdr)).toThrow('IHDR chunk must come first');

    const beforeIhdr = Buffer.concat([
      signature,
      chunk('tEXt', Buffer.from('a\0b')),
      chunk('IHDR', ihdr),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(beforeIhdr)).toThrow('before IHDR');

    const noIhdr = Buffer.concat([signature, chunk('IEND', Buffer.alloc(0))]);
    expect(() => decodePng(noIhdr)).toThrow('before IHDR');
    expect(() => decodePng(signature)).toThrow('missing its IHDR');

    const noIdat = Buffer.concat([signature, chunk('IHDR', ihdr), chunk('IEND', Buffer.alloc(0))]);
    expect(() => decodePng(noIdat)).toThrow('no IDAT');

    const noIend = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', deflateSync(Buffer.from([0, 0]))),
    ]);
    expect(() => decodePng(noIend)).toThrow('missing its IEND');

    const badIend = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', deflateSync(Buffer.from([0, 0]))),
      chunk('IEND', Buffer.from([1])),
    ]);
    expect(() => decodePng(badIend)).toThrow('IEND chunk must be empty');

    const indexedIhdr = makeIhdr(1, 1, 8, 3);
    for (const palette of [Buffer.alloc(0), Buffer.alloc(4), Buffer.alloc(771)]) {
      const badPalette = Buffer.concat([
        signature,
        chunk('IHDR', indexedIhdr),
        chunk('PLTE', palette),
        chunk('IDAT', deflateSync(Buffer.from([0, 0]))),
        chunk('IEND', Buffer.alloc(0)),
      ]);
      expect(() => decodePng(badPalette)).toThrow('PLTE palette is malformed');
    }

    const indexedNoPalette = Buffer.concat([
      signature,
      chunk('IHDR', indexedIhdr),
      chunk('IDAT', deflateSync(Buffer.from([0, 0]))),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(indexedNoPalette)).toThrow('missing its PLTE');

    const corruptIdat = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', Buffer.from('not deflate')),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(corruptIdat)).toThrow('IDAT stream is corrupt');

    // IDAT data is present but its CRC is missing: header is complete, CRC is not.
    const idatData = deflateSync(Buffer.from([0, 1]));
    const noIdatCrcWithLength = Buffer.concat([
      signature,
      (() => {
        const len = Buffer.alloc(4);
        len.writeUInt32BE(idatData.length);
        return len;
      })(),
      Buffer.from('IDAT', 'latin1'),
      idatData,
    ]);
    expect(() => decodePng(noIdatCrcWithLength)).toThrow('Truncated PNG IDAT chunk');

    const shortData = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', deflateSync(Buffer.from([0]))),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(shortData)).toThrow('unexpected size');

    const tooMuchData = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', deflateSync(Buffer.from([0, 1, 2]))),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(tooMuchData)).toThrow('corrupt or larger');

    const badFilter = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      chunk('IDAT', deflateSync(Buffer.from([9, 0]))),
      chunk('IEND', Buffer.alloc(0)),
    ]);
    expect(() => decodePng(badFilter)).toThrow('Unsupported PNG scanline filter');

    const indexed = indexedPng({ width: 1, height: 1, bitDepth: 8, indices: [99] });
    expect(() => decodePng(indexed)).toThrow('palette index is out of range');
  });

  it('skips unknown ancillary chunks after IHDR', () => {
    const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = Buffer.alloc(13);
    ihdr.writeUInt32BE(1, 0);
    ihdr.writeUInt32BE(1, 4);
    ihdr[8] = 8;
    ihdr[9] = 0;
    const textChunk = chunk('tEXt', Buffer.from('key\0value'));
    const idat = chunk('IDAT', deflateSync(Buffer.from([0, 0])));
    const png = Buffer.concat([
      signature,
      chunk('IHDR', ihdr),
      textChunk,
      idat,
      chunk('IEND', Buffer.alloc(0)),
    ]);
    const decoded = decodePng(png);
    expect(decoded.width).toBe(1);
    expect(decoded.height).toBe(1);
    expect(decoded.data[0]).toBe(0);
  });
});

describe('dHash computation and catalog matching', () => {
  it('detects identical, brightness-shifted and resized clones but not unrelated icons', () => {
    const detector = new IconPerceptualHashDetector();
    const original = rgbaPng(32, 32);
    const originalHash = computeDHash(decodePng(original));
    const catalog = [{ asset: 'OFFICIAL', issuer: OFFICIAL_ISSUER, dhash: originalHash }];

    const identical = detector.detect(original, IMPOSTOR_ISSUER, { catalog });
    expect(identical.ok).toBe(false);
    expect(identical.findings).toHaveLength(1);
    expect(identical.findings[0]).toMatchObject({
      rule: ICON_CLONE_RULE,
      severity: 'error',
      asset: 'OFFICIAL',
      distance: 0,
      officialIssuer: OFFICIAL_ISSUER,
      observedIssuer: IMPOSTOR_ISSUER,
    });
    expect(identical.matches).toBe(identical.findings);

    const bright = detector.detect(rgbaPng(32, 32, 25), IMPOSTOR_ISSUER, { catalog });
    expect(bright.ok).toBe(false);
    expect(bright.findings[0]?.distance).toBeLessThanOrEqual(DEFAULT_DHASH_THRESHOLD);

    const resized = detector.detect(rgbaPng(64, 64, 0, 32), IMPOSTOR_ISSUER, { catalog });
    expect(resized.ok).toBe(false);
    expect(resized.findings[0]?.distance).toBeLessThanOrEqual(DEFAULT_DHASH_THRESHOLD);

    const unrelated: RgbaImage = {
      width: 32,
      height: 32,
      data: new Uint8Array(32 * 32 * 4),
    };
    for (let y = 0; y < 32; y++) {
      for (let x = 0; x < 32; x++) {
        const value = (x + y) % 2 === 0 ? 250 : 5;
        const out = (y * 32 + x) * 4;
        unrelated.data[out] = value;
        unrelated.data[out + 1] = value;
        unrelated.data[out + 2] = value;
        unrelated.data[out + 3] = 255;
      }
    }
    const unrelatedReport = detector.detect(unrelated, IMPOSTOR_ISSUER, { catalog });
    expect(unrelatedReport.ok).toBe(true);
    expect(unrelatedReport.findings).toEqual([]);
    expect(hammingDistance(originalHash, unrelatedReport.dhash)).toBeGreaterThan(8);
  });

  it('allows the official issuer but flags clones under any other issuer', () => {
    const image = rgbaImage(16, 16);
    const hash = computeDHash(image);
    const catalog = [{ issuer: OFFICIAL_ISSUER, dhash: hash }];
    const detector = new IconPerceptualHashDetector({ catalog });

    const authorized = detector.detectRgba(image, OFFICIAL_ISSUER);
    expect(authorized).toMatchObject({
      ok: true,
      issuer: OFFICIAL_ISSUER,
      dhash: hash,
      width: 16,
      height: 16,
      catalogSize: 1,
      threshold: DEFAULT_DHASH_THRESHOLD,
    });
    expect(authorized.findings).toEqual([]);
    expect(authorized.matches).toBe(authorized.findings);

    const impostor = detector.detectRgba(image, IMPOSTOR_ISSUER);
    expect(impostor.ok).toBe(false);
    expect(impostor.findings[0]?.asset).toBe(OFFICIAL_ISSUER);
    expect(impostor.findings[0]?.message).toContain('near-identical clone');
  });

  it('supports threshold overrides and constructor catalogs', () => {
    const image = rgbaImage(12, 12);
    const hash = computeDHash(image);
    const entry = { asset: 'A', issuer: OFFICIAL_ISSUER, dhash: hash };
    const detector = new IconPerceptualHashDetector([entry]);

    expect(detector.detectRgba(image, IMPOSTOR_ISSUER).ok).toBe(false);
    expect(detector.detectRgba(image, IMPOSTOR_ISSUER, { catalog: [], threshold: 0 }).ok).toBe(
      true,
    );
    expect(detector.detectRgba(image, IMPOSTOR_ISSUER, { threshold: 0 }).ok).toBe(false);
    expect(detector.detectRgba(image, IMPOSTOR_ISSUER, { catalog: [entry] }).ok).toBe(false);
    expect(() => new IconPerceptualHashDetector({ threshold: -1 })).toThrow('between 0 and 64');
    expect(() =>
      new IconPerceptualHashDetector({ threshold: 65 }).detectRgba(image, IMPOSTOR_ISSUER),
    ).toThrow('between 0 and 64');
    expect(() => detector.detectRgba(image, IMPOSTOR_ISSUER, { threshold: 1.5 })).toThrow(
      'between 0 and 64',
    );
  });

  it('exposes helper methods and validates raw image inputs', () => {
    const detector = new IconPerceptualHashDetector();
    const image = rgbaImage(10, 10);
    const decoded = detector.decodePng(rgbaPng(10, 10));
    expect(detector.computeHash(decoded)).toBe(detector.computeHash(image));
    expect(detector.compare('0000000000000000', 'ffffffffffffffff')).toBe(64);
    expect(hammingDistance('abcdef0123456789', 'ABCDEF0123456789')).toBe(0);

    expect(() => computeDHash({ width: 0, height: 1, data: new Uint8Array(0) })).toThrow(
      'positive',
    );
    expect(() => computeDHash({ width: 1.5, height: 1, data: new Uint8Array(6) })).toThrow(
      'positive',
    );
    expect(() =>
      computeDHash({
        width: MAX_ICON_DIMENSION + 1,
        height: 1,
        data: new Uint8Array(4),
      }),
    ).toThrow('exceed the');
    expect(() => computeDHash({ width: 2, height: 2, data: new Uint8Array(4) })).toThrow(
      'RGBA buffer length',
    );
    expect(() => hammingDistance('xyz', '0000000000000000')).toThrow('64-bit hex');
    expect(() => hammingDistance('0000000000000000', 'xyz')).toThrow('64-bit hex');
    expect(OFFICIAL_ASSET_ICON_CATALOG.length).toBeGreaterThan(0);
  });

  it('parses catalog variants and rejects malformed catalogs', () => {
    const digest = 'ABCDEF0123456789';
    expect(parseIconCatalog([{ asset: 'A', issuer: OFFICIAL_ISSUER, dhash: digest }])).toEqual([
      { asset: 'A', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);
    expect(parseIconCatalog([{ code: 'B', issuer: OFFICIAL_ISSUER, hash: digest }])).toEqual([
      { asset: 'B', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);
    expect(parseIconCatalog([{ assetCode: 'C', issuer: OFFICIAL_ISSUER, dhash: digest }])).toEqual([
      { asset: 'C', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);
    expect(parseIconCatalog({ entries: [{ issuer: OFFICIAL_ISSUER, dhash: digest }] })).toEqual([
      { issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);
    expect(
      parseIconCatalog({ catalog: [{ issuer: OFFICIAL_ISSUER, dhash: digest }] }),
    ).toHaveLength(1);

    expect(
      parseIconCatalog({
        [`USDC:${OFFICIAL_ISSUER}`]: { dhash: digest },
        [`EURC:${OFFICIAL_ISSUER}`]: { dhash: digest, asset: 'Euro' },
        [`AQUA:${OFFICIAL_ISSUER}`]: { dhash: digest, code: 'Aqua' },
        [`XLM:${OFFICIAL_ISSUER}`]: digest,
        [`G${IMPOSTOR_ISSUER}`]: digest,
        [`${IMPOSTOR_ISSUER}`]: digest,
        [`ASSET:${IMPOSTOR_ISSUER}`]: { dhash: digest, issuer: OFFICIAL_ISSUER },
      }),
    ).toEqual([
      { asset: 'USDC', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
      { asset: 'Euro', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
      { asset: 'Aqua', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
      { asset: 'XLM', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
      { issuer: `G${IMPOSTOR_ISSUER}`, dhash: digest.toLowerCase() },
      { issuer: IMPOSTOR_ISSUER, dhash: digest.toLowerCase() },
      { asset: 'ASSET', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);

    expect(parseIconCatalog([])).toEqual([]);
    expect(() => parseIconCatalog(null)).toThrow('Invalid icon catalog');
    expect(() => parseIconCatalog({})).toThrow('Invalid icon catalog');
    expect(() => parseIconCatalog([42])).toThrow('entry 1 must be an object');
    const throwingEntry = Object.defineProperty({ dhash: digest }, 'issuer', {
      get(): string {
        throw 'boom';
      },
      enumerable: true,
    });
    expect(() => parseIconCatalog([throwingEntry as unknown])).toThrow('boom');
    expect(() => parseIconCatalog([{ dhash: digest }])).toThrow('missing an issuer');
    expect(() => parseIconCatalog([{ issuer: OFFICIAL_ISSUER, dhash: 'short' }])).toThrow(
      '64-bit dHash',
    );
    expect(() => parseIconCatalog({ [`USDC:${OFFICIAL_ISSUER}`]: { dhash: 'short' } })).toThrow(
      '64-bit dHash',
    );
    expect(
      parseIconCatalog({ [`${OFFICIAL_ISSUER}`]: { dhash: digest, code: 'MapCode' } }),
    ).toEqual([{ asset: 'MapCode', issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() }]);
    expect(parseIconCatalog({ [`:${OFFICIAL_ISSUER}`]: { dhash: digest } })).toEqual([
      { issuer: OFFICIAL_ISSUER, dhash: digest.toLowerCase() },
    ]);
    expect(parseIconCatalog({ GONLY: { dhash: digest } })).toEqual([
      { issuer: 'GONLY', dhash: digest.toLowerCase() },
    ]);
  });
});

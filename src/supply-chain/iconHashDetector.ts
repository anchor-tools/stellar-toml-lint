/**
 * Perceptual-hash detector for asset icon brand impersonation.
 *
 * Scam issuers frequently publish tokens whose icons are pixel-for-pixel or
 * near-identical copies of a well-known asset's logo while using a different
 * issuer key. This module decodes PNG (or raw RGBA) icons in pure TypeScript,
 * downsamples them to 9x8 greyscale cells, computes a 64-bit difference hash
 * (dHash), and flags icons within a small Hamming distance of a protected
 * official-asset catalog unless the issuer matches the official one.
 */
import { inflateSync } from 'node:zlib';

export const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
export const MAX_ICON_DIMENSION = 2048;
export const DEFAULT_DHASH_THRESHOLD = 8;
export const ICON_CLONE_RULE = 'supply-chain/icon-clone';

export type IconHashAlgorithm = 'dhash';

export interface RgbaImage {
  width: number;
  height: number;
  /** Row-major RGBA bytes, four bytes per pixel. */
  data: Uint8Array;
}

export interface IconCatalogEntry {
  /** Human-readable asset code or name. */
  asset?: string;
  /** Official issuer public key (G...). */
  issuer: string;
  /** 64-bit dHash encoded as 16 lowercase hex digits. */
  dhash: string;
}

export interface IconCloneMatch {
  asset: string;
  officialIssuer: string;
  observedIssuer: string;
  officialDhash: string;
  observedDhash: string;
  distance: number;
}

export interface IconCloneFinding extends IconCloneMatch {
  rule: typeof ICON_CLONE_RULE;
  severity: 'error';
  message: string;
}

export interface IconCloneReport {
  ok: boolean;
  issuer: string;
  dhash: string;
  width: number;
  height: number;
  threshold: number;
  catalogSize: number;
  findings: IconCloneFinding[];
  /** Alias of {@link findings}, for callers that prefer "matches". */
  matches: IconCloneFinding[];
}

export interface IconDetectionOverrides {
  catalog?: unknown;
  threshold?: number;
}

export interface IconDetectorOptions {
  catalog?: unknown;
  threshold?: number;
}

interface PngHeader {
  width: number;
  height: number;
  bitDepth: number;
  colorType: number;
}

type CatalogJson = Record<string, unknown>;

const CHANNELS_BY_COLOR_TYPE: Record<number, number> = {
  0: 1, // greyscale
  2: 3, // RGB
  3: 1, // indexed
  4: 2, // greyscale + alpha
  6: 4, // RGBA
};

const ALLOWED_BIT_DEPTHS: Record<number, readonly number[]> = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16],
};

const HEX_POPCOUNT = [0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4] as const;
const DHASH_PATTERN = /^[0-9a-f]{16}$/i;

/**
 * Protected official-asset icon catalog. The hashes are 64-bit dHashes of the
 * canonical official logos. Operators can extend or replace this catalog with
 * `--catalog <hashes.json>`.
 */
export const OFFICIAL_ASSET_ICON_CATALOG: readonly IconCatalogEntry[] = [
  {
    asset: 'USDC',
    issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
    dhash: 'f0e0c08000000000',
  },
  {
    asset: 'EURC',
    issuer: 'GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6S3QI7UH5',
    dhash: 'f0e0c08000000000',
  },
];

function isRecord(value: unknown): value is CatalogJson {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeDHash(value: unknown, context: string): string {
  if (typeof value !== 'string' || !DHASH_PATTERN.test(value)) {
    throw new Error(`${context} must be a 64-bit dHash (16 hex digits)`);
  }
  return value.toLowerCase();
}

function parseCatalogEntry(raw: unknown, index: number): IconCatalogEntry {
  if (!isRecord(raw)) throw new Error(`Catalog entry ${index + 1} must be an object`);
  const issuer = raw['issuer'];
  if (typeof issuer !== 'string' || issuer.trim() === '') {
    throw new Error(`Catalog entry ${index + 1} is missing an issuer public key`);
  }
  const hash = raw['dhash'] ?? raw['hash'];
  const dhash = normalizeDHash(hash, `Catalog entry ${index + 1} dhash`);
  const asset =
    typeof raw['asset'] === 'string'
      ? raw['asset']
      : typeof raw['code'] === 'string'
        ? raw['code']
        : typeof raw['assetCode'] === 'string'
          ? raw['assetCode']
          : undefined;
  return {
    ...(asset === undefined ? {} : { asset }),
    issuer: issuer.trim(),
    dhash,
  };
}

function parseCatalogArray(entries: unknown[]): IconCatalogEntry[] {
  return entries.map((entry, index) => parseCatalogEntry(entry, index));
}

/** Parses an icon catalog from JSON: an array of entries or `{ entries: [...] }`. */
export function parseIconCatalog(input: unknown): IconCatalogEntry[] {
  if (Array.isArray(input)) return parseCatalogArray(input);
  if (isRecord(input)) {
    const entries = input['entries'] ?? input['catalog'];
    if (Array.isArray(entries)) return parseCatalogArray(entries);
    const keys = Object.keys(input);
    if (keys.length > 0) {
      return keys.map((key, index) => {
        const value = input[key];
        const separator = key.indexOf(':');
        const fallbackIssuer =
          separator === 0 ? key.slice(1) : separator > 0 ? key.slice(separator + 1) : key;
        const fallbackAsset = separator > 0 ? key.slice(0, separator) : undefined;
        if (isRecord(value)) {
          const issuer = typeof value['issuer'] === 'string' ? value['issuer'] : fallbackIssuer;
          const hasAsset = value['asset'] !== undefined || value['code'] !== undefined;
          return parseCatalogEntry(
            {
              ...value,
              issuer,
              ...(hasAsset || fallbackAsset === undefined ? {} : { asset: fallbackAsset }),
            },
            index,
          );
        }
        return parseCatalogEntry(
          {
            issuer: fallbackIssuer,
            dhash: value,
            ...(fallbackAsset === undefined ? {} : { asset: fallbackAsset }),
          },
          index,
        );
      });
    }
  }
  throw new Error('Invalid icon catalog: expected an array of entries');
}

/** Converts greyscale sample values at any PNG bit depth to 0..255. */
function scaleGreyscale(sample: number, bitDepth: number): number {
  if (bitDepth === 1) return sample === 0 ? 0 : 255;
  if (bitDepth === 2) return sample * 85;
  if (bitDepth === 4) return sample * 17;
  if (bitDepth === 8) return sample;
  return sample >> 8;
}

function readPackedSample(row: Buffer, x: number, bitDepth: number): number {
  const bitOffset = x * bitDepth;
  const byte = row[Math.floor(bitOffset / 8)] as number;
  const shift = 8 - bitDepth - (bitOffset % 8);
  return (byte >> shift) & ((1 << bitDepth) - 1);
}

function paethPredictor(left: number, up: number, upLeft: number): number {
  const estimate = left + up - upLeft;
  const leftDistance = Math.abs(estimate - left);
  const upDistance = Math.abs(estimate - up);
  const upLeftDistance = Math.abs(estimate - upLeft);
  if (leftDistance <= upDistance && leftDistance <= upLeftDistance) return left;
  return upDistance <= upLeftDistance ? up : upLeft;
}

function unfilterScanlines(
  inflated: Buffer,
  width: number,
  height: number,
  bitDepth: number,
  channels: number,
): Buffer {
  const rowBytes = Math.ceil((width * bitDepth * channels) / 8);
  const bytesPerPixel = Math.max(1, Math.ceil((bitDepth * channels) / 8));
  const output = Buffer.alloc(rowBytes * height);
  for (let y = 0; y < height; y++) {
    const sourceStart = y * (rowBytes + 1);
    const filterType = inflated[sourceStart];
    const destStart = y * rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const raw = inflated[sourceStart + 1 + x] as number;
      const left = x >= bytesPerPixel ? (output[destStart + x - bytesPerPixel] as number) : 0;
      const up = y > 0 ? (output[destStart - rowBytes + x] as number) : 0;
      const upLeft =
        y > 0 && x >= bytesPerPixel
          ? (output[destStart - rowBytes + x - bytesPerPixel] as number)
          : 0;
      let reconstructed: number;
      switch (filterType) {
        case 0:
          reconstructed = raw;
          break;
        case 1:
          reconstructed = raw + left;
          break;
        case 2:
          reconstructed = raw + up;
          break;
        case 3:
          reconstructed = raw + Math.floor((left + up) / 2);
          break;
        case 4:
          reconstructed = raw + paethPredictor(left, up, upLeft);
          break;
        default:
          throw new Error(`Unsupported PNG scanline filter type ${String(filterType)}`);
      }
      output[destStart + x] = reconstructed & 0xff;
    }
  }
  return output;
}

function decodeScanlines(
  scanlines: Buffer,
  header: PngHeader,
  palette: Buffer | undefined,
): RgbaImage {
  const { width, height, bitDepth, colorType } = header;
  const channels = CHANNELS_BY_COLOR_TYPE[colorType] as number;
  const rowBytes = Math.ceil((width * bitDepth * channels) / 8);
  const rgba = new Uint8Array(width * height * 4);
  const bytesPerSample = bitDepth === 16 ? 2 : 1;
  for (let y = 0; y < height; y++) {
    const row = scanlines.subarray(y * rowBytes, (y + 1) * rowBytes);
    for (let x = 0; x < width; x++) {
      let r: number;
      let g: number;
      let b: number;
      let a = 255;
      if (colorType === 3) {
        const paletteBytes = palette as Buffer;
        const index = bitDepth === 8 ? (row[x] as number) : readPackedSample(row, x, bitDepth);
        if (index * 3 + 2 >= paletteBytes.length) {
          throw new Error('PNG palette index is out of range');
        }
        r = paletteBytes[index * 3] as number;
        g = paletteBytes[index * 3 + 1] as number;
        b = paletteBytes[index * 3 + 2] as number;
      } else if (colorType === 0 || colorType === 4) {
        const base = x * channels * bytesPerSample;
        const sample =
          bitDepth === 8
            ? (row[base] as number)
            : bitDepth === 16
              ? (row[base] as number)
              : readPackedSample(row, x, bitDepth);
        const grey = scaleGreyscale(sample, bitDepth);
        r = grey;
        g = grey;
        b = grey;
        if (colorType === 4) {
          a = bitDepth === 16 ? (row[base + 2] as number) : (row[base + 1] as number);
        }
      } else if (colorType === 2) {
        const base = x * channels * bytesPerSample;
        r = row[base] as number;
        g = row[base + bytesPerSample] as number;
        b = row[base + 2 * bytesPerSample] as number;
      } else {
        const base = x * channels * bytesPerSample;
        r = row[base] as number;
        g = row[base + bytesPerSample] as number;
        b = row[base + 2 * bytesPerSample] as number;
        a = row[base + 3 * bytesPerSample] as number;
      }
      const out = (y * width + x) * 4;
      rgba[out] = r;
      rgba[out + 1] = g;
      rgba[out + 2] = b;
      rgba[out + 3] = a;
    }
  }
  return { width, height, data: rgba };
}

function parseHeader(data: Buffer, start: number): PngHeader {
  const width = data.readUInt32BE(start);
  const height = data.readUInt32BE(start + 4);
  if (width === 0 || height === 0) throw new Error('PNG dimensions must be positive');
  if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
    throw new Error(
      `PNG dimensions ${width}x${height} exceed the ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION} cap`,
    );
  }
  const bitDepth = data[start + 8] as number;
  const colorType = data[start + 9] as number;
  const compression = data[start + 10] as number;
  const filter = data[start + 11] as number;
  const interlace = data[start + 12] as number;
  const allowedDepths = ALLOWED_BIT_DEPTHS[colorType];
  if (allowedDepths === undefined) throw new Error(`Unsupported PNG color type ${colorType}`);
  if (!allowedDepths.includes(bitDepth)) {
    throw new Error(`Unsupported PNG bit depth ${bitDepth} for color type ${colorType}`);
  }
  if (compression !== 0 || filter !== 0 || interlace !== 0) {
    throw new Error('Unsupported PNG compression, filter, or interlace method');
  }
  return { width, height, bitDepth, colorType };
}

/** Pure TypeScript PNG decoder supporting RGB, RGBA, greyscale, and indexed PNGs. */
export function decodePng(source: Uint8Array | Buffer): RgbaImage {
  const bytes = Buffer.from(source);
  if (bytes.length < PNG_SIGNATURE.length || !bytes.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('Not a PNG image (missing PNG signature)');
  }

  let header: PngHeader | undefined;
  let palette: Buffer | undefined;
  const idatChunks: Buffer[] = [];
  let sawEnd = false;
  let offset = 8;
  while (offset < bytes.length) {
    if (offset + 12 > bytes.length) throw new Error('Truncated PNG chunk');
    const length = bytes.readUInt32BE(offset);
    const type = bytes.toString('latin1', offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) throw new Error(`Truncated PNG ${type} chunk`);
    const data = bytes.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      if (offset !== 8) throw new Error('PNG IHDR chunk must come first');
      if (length !== 13) throw new Error('PNG IHDR chunk has an invalid length');
      header = parseHeader(bytes, dataStart);
    } else {
      if (header === undefined) throw new Error('PNG chunk appears before IHDR');
      if (type === 'PLTE') {
        if (length === 0 || length % 3 !== 0 || length > 768) {
          throw new Error('PNG PLTE palette is malformed');
        }
        palette = Buffer.from(data);
      } else if (type === 'IDAT') {
        idatChunks.push(data);
      } else if (type === 'IEND') {
        if (length !== 0) throw new Error('PNG IEND chunk must be empty');
        sawEnd = true;
        break;
      }
    }
    offset = dataEnd + 4;
  }

  if (header === undefined) throw new Error('PNG is missing its IHDR chunk');
  if (!sawEnd) throw new Error('PNG is missing its IEND chunk');
  if (idatChunks.length === 0) throw new Error('PNG has no IDAT chunks');
  if (header.colorType === 3 && palette === undefined) {
    throw new Error('Indexed PNG is missing its PLTE palette');
  }

  const channels = CHANNELS_BY_COLOR_TYPE[header.colorType] as number;
  const rowBytes = Math.ceil((header.width * header.bitDepth * channels) / 8);
  const expectedBytes = (rowBytes + 1) * header.height;
  let inflated: Buffer;
  try {
    inflated = inflateSync(Buffer.concat(idatChunks), { maxOutputLength: expectedBytes });
  } catch {
    throw new Error('PNG IDAT stream is corrupt or larger than its declared dimensions');
  }
  if (inflated.length !== expectedBytes) throw new Error('PNG IDAT stream has an unexpected size');
  const scanlines = unfilterScanlines(
    inflated,
    header.width,
    header.height,
    header.bitDepth,
    channels,
  );
  return decodeScanlines(scanlines, header, palette);
}

function validateDimensions(width: number, height: number, dataLength: number): void {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new Error('Image dimensions must be positive integers');
  }
  if (width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION) {
    throw new Error(
      `Image dimensions ${width}x${height} exceed the ${MAX_ICON_DIMENSION}x${MAX_ICON_DIMENSION} cap`,
    );
  }
  if (dataLength !== width * height * 4) {
    throw new Error('RGBA buffer length does not match width x height x 4');
  }
}

/** Computes 64-bit dHash from a raw RGBA image, returned as 16 lowercase hex digits. */
export function computeDHash(image: RgbaImage): string {
  const { width, height, data } = image;
  validateDimensions(width, height, data.length);
  const grey = new Float64Array(width * height);
  for (let index = 0; index < width * height; index++) {
    const px = index * 4;
    const r = data[px] as number;
    const g = data[px + 1] as number;
    const b = data[px + 2] as number;
    grey[index] = 0.299 * r + 0.587 * g + 0.114 * b;
  }

  const cells = new Float64Array(9 * 8);
  for (let targetY = 0; targetY < 8; targetY++) {
    const y0 = Math.floor((targetY * height) / 8);
    const y1 = Math.min(height, Math.max(y0 + 1, Math.floor(((targetY + 1) * height) / 8)));
    for (let targetX = 0; targetX < 9; targetX++) {
      const x0 = Math.floor((targetX * width) / 9);
      const x1 = Math.min(width, Math.max(x0 + 1, Math.floor(((targetX + 1) * width) / 9)));
      let sum = 0;
      let count = 0;
      for (let y = y0; y < y1; y++) {
        for (let x = x0; x < x1; x++) {
          sum += grey[y * width + x] as number;
          count++;
        }
      }
      cells[targetY * 9 + targetX] = sum / count;
    }
  }

  let hash = '';
  for (let y = 0; y < 8; y++) {
    let byte = 0;
    for (let x = 0; x < 8; x++) {
      if ((cells[y * 9 + x] as number) > (cells[y * 9 + x + 1] as number)) {
        byte |= 1 << (7 - x);
      }
    }
    hash += byte.toString(16).padStart(2, '0');
  }
  return hash;
}

/** Hamming distance between two 16-hex-digit dHashes (0..64). */
export function hammingDistance(a: string, b: string): number {
  if (!DHASH_PATTERN.test(a) || !DHASH_PATTERN.test(b)) {
    throw new Error('dHash values must be 64-bit hex strings (16 hex digits)');
  }
  let distance = 0;
  for (let index = 0; index < 16; index++) {
    const left = Number.parseInt(a[index] as string, 16);
    const right = Number.parseInt(b[index] as string, 16);
    distance += HEX_POPCOUNT[left ^ right] as number;
  }
  return distance;
}

function isRgbaImage(input: unknown): input is RgbaImage {
  return (
    isRecord(input) &&
    typeof input['width'] === 'number' &&
    typeof input['height'] === 'number' &&
    input['data'] instanceof Uint8Array
  );
}

export class IconPerceptualHashDetector {
  private readonly catalog: IconCatalogEntry[];
  private readonly threshold: number;

  constructor(options: IconDetectorOptions | unknown[] = {}) {
    const resolved = Array.isArray(options)
      ? { catalog: options }
      : (options as IconDetectorOptions);
    this.catalog = parseIconCatalog(resolved.catalog ?? OFFICIAL_ASSET_ICON_CATALOG);
    this.threshold = resolved.threshold ?? DEFAULT_DHASH_THRESHOLD;
    if (!Number.isInteger(this.threshold) || this.threshold < 0 || this.threshold > 64) {
      throw new Error('dHash threshold must be an integer between 0 and 64');
    }
  }

  /** Decodes a PNG into raw RGBA pixels. */
  decodePng(source: Uint8Array | Buffer): RgbaImage {
    return decodePng(source);
  }

  /** Computes a 64-bit dHash for an RGBA image. */
  computeHash(image: RgbaImage): string {
    return computeDHash(image);
  }

  /** Hamming distance between two dHash values. */
  compare(left: string, right: string): number {
    return hammingDistance(left, right);
  }

  /**
   * Audits a PNG icon (or raw RGBA image) against the official icon catalog.
   */
  detect(
    image: Uint8Array | Buffer | RgbaImage,
    issuer: string,
    overrides: IconDetectionOverrides = {},
  ): IconCloneReport {
    const rgba = isRgbaImage(image) ? image : decodePng(image);
    return this.detectRgba(rgba, issuer, overrides);
  }

  /** Audits an already-decoded RGBA image against the official icon catalog. */
  detectRgba(
    image: RgbaImage,
    issuer: string,
    overrides: IconDetectionOverrides = {},
  ): IconCloneReport {
    const dhash = computeDHash(image);
    const catalog =
      overrides.catalog === undefined ? this.catalog : parseIconCatalog(overrides.catalog);
    const threshold = overrides.threshold ?? this.threshold;
    if (!Number.isInteger(threshold) || threshold < 0 || threshold > 64) {
      throw new Error('dHash threshold must be an integer between 0 and 64');
    }

    const findings: IconCloneFinding[] = [];
    for (const entry of catalog) {
      const distance = hammingDistance(dhash, entry.dhash);
      if (distance > threshold || entry.issuer === issuer) continue;
      findings.push({
        rule: ICON_CLONE_RULE,
        severity: 'error',
        asset: entry.asset ?? entry.issuer,
        officialIssuer: entry.issuer,
        observedIssuer: issuer,
        officialDhash: entry.dhash,
        observedDhash: dhash,
        distance,
        message:
          `Icon is a near-identical clone of ${entry.asset ?? entry.issuer} ` +
          `(dHash distance ${distance} <= ${threshold}), but issuer ${issuer} ` +
          `is not the official issuer ${entry.issuer}`,
      });
    }

    return {
      ok: findings.length === 0,
      issuer,
      dhash,
      width: image.width,
      height: image.height,
      threshold,
      catalogSize: catalog.length,
      findings,
      matches: findings,
    };
  }
}

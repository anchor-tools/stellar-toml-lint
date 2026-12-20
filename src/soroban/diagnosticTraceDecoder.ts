/**
 * Soroban `DiagnosticEvent` failure-trace decoder and call-stack reconstructor.
 *
 * `simulateTransaction` and Soroban RPC return diagnostic events as base64
 * `DiagnosticEvent` XDR. The `fn_call`, `fn_return`, and `error` system events
 * reconstruct the invocation stack, which points at the exact failing leaf
 * contract, function, arguments, and host error code.
 *
 * The decoder also reads a contract WASM's `contractspecv0` section to enrich
 * numeric custom contract error codes (`Contract(N)`) with their enum names.
 */
import { Address, cereal, xdr } from '@stellar/stellar-base';
import type { Diagnostic, Rule } from '../types.js';

export const TRACE_DECODE_RULE = 'soroban/diagnostic-event-trace';

export type TraceFrameKind =
  'fn_call' | 'fn_return' | 'contract_event' | 'error' | 'core_metrics' | 'other';

export interface TraceFrame {
  kind: TraceFrameKind;
  depth: number;
  contractId?: string;
  functionName?: string;
  args?: string[];
  returnValue?: string;
  errorType?: string;
  errorCode?: string;
  errorContractCode?: number;
  errorName?: string;
  raw?: string;
  inSuccessfulContractCall: boolean;
  children?: TraceFrame[];
}

export interface TraceReport {
  frames: TraceFrame[];
  roots: TraceFrame[];
  failedLeaf?: TraceFrame;
  eventCount: number;
  errors: string[];
}

export interface ErrorEnumSpec {
  name: string;
  cases: { name: string; value: number; doc?: string }[];
}

export interface DecodedDiagnosticEvent {
  topic: string;
  contractId?: string;
  inSuccessfulContractCall: boolean;
  frame: TraceFrame;
}

function symbolOf(value: xdr.ScVal | undefined): string | undefined {
  if (value === undefined) return undefined;
  switch (value.switch().name) {
    case 'scvSymbol':
      return value.sym().toString();
    case 'scvString':
      return value.str().toString();
    default:
      return undefined;
  }
}

/** Renders an `ScVal` into a compact human-readable representation. */
export function summarizeScVal(value: xdr.ScVal): string {
  try {
    switch (value.switch().name) {
      case 'scvVoid':
        return 'void';
      case 'scvBool':
        return String(value.b());
      case 'scvU32':
        return String(value.u32());
      case 'scvI32':
        return String(value.i32());
      case 'scvU64':
        return value.u64().toString();
      case 'scvI64':
        return value.i64().toString();
      case 'scvU128': {
        const parts = value.u128();
        return ((BigInt(parts.hi().toString()) << 64n) + BigInt(parts.lo().toString())).toString();
      }
      case 'scvI128': {
        const parts = value.i128();
        return ((BigInt(parts.hi().toString()) << 64n) + BigInt(parts.lo().toString())).toString();
      }
      case 'scvSymbol':
        return `"${value.sym().toString()}"`;
      case 'scvString':
        return JSON.stringify(value.str().toString());
      case 'scvBytes':
        return `bytes(${value.bytes().toString('hex')})`;
      case 'scvAddress':
        return Address.fromScAddress(value.address()).toString();
      case 'scvVec': {
        const items = value.vec() ?? [];
        return `[${items.map((item) => summarizeScVal(item)).join(', ')}]`;
      }
      case 'scvMap': {
        const entries = value.map() ?? [];
        return `{${entries
          .map((entry) => `${summarizeScVal(entry.key())}: ${summarizeScVal(entry.val())}`)
          .join(', ')}}`;
      }
      case 'scvError':
        return summarizeScError(value.error());
      default:
        return value.switch().name;
    }
  } catch {
    return value.switch().name;
  }
}

function summarizeScError(error: xdr.ScError): string {
  const kind = error.switch().name;
  if (kind === 'sceContract') return `Contract(${error.contractCode()})`;
  try {
    return `${kind.replace(/^sce/, '')}(${error.code().name})`;
  } catch {
    return kind.replace(/^sce/, '');
  }
}

function parseScError(error: xdr.ScError): {
  errorType: string;
  errorCode?: string;
  errorContractCode?: number;
} {
  const kind = error.switch().name;
  if (kind === 'sceContract') {
    return { errorType: 'Contract', errorContractCode: Number(error.contractCode()) };
  }
  let code: string | undefined;
  try {
    code = error.code().name;
  } catch {
    code = undefined;
  }
  return {
    errorType: kind.replace(/^sce/, ''),
    ...(code !== undefined ? { errorCode: code } : {}),
  };
}

function readLeb128(wasm: Buffer, offset: number): { value: number; next: number } | undefined {
  let value = 0;
  let shift = 0;
  let pos = offset;
  while (pos < wasm.length) {
    const byte = wasm[pos] as number;
    value |= (byte & 0x7f) << shift;
    pos++;
    if ((byte & 0x80) === 0) return { value: value >>> 0, next: pos };
    shift += 7;
    if (shift > 28) return undefined;
  }
  return undefined;
}

function wasmCustomSection(wasm: Buffer, name: string): Buffer | undefined {
  if (wasm.length < 8 || wasm.readUInt32BE(0) !== 0x0061736d) return undefined;
  let pos = 8;
  while (pos < wasm.length) {
    const id = wasm[pos] as number;
    const size = readLeb128(wasm, pos + 1);
    if (size === undefined) return undefined;
    const start = size.next;
    const end = start + size.value;
    if (end > wasm.length) return undefined;
    if (id === 0) {
      const nameLength = readLeb128(wasm, start);
      if (nameLength !== undefined) {
        const nameStart = nameLength.next;
        const nameEnd = nameStart + nameLength.value;
        if (nameEnd <= end && wasm.toString('utf8', nameStart, nameEnd) === name) {
          return wasm.subarray(nameEnd, end);
        }
      }
    }
    pos = end;
  }
  return undefined;
}

/** Reads custom error enum definitions from a contract WASM's spec section. */
export function parseErrorEnumSpec(wasm: Buffer): ErrorEnumSpec[] {
  const section = wasmCustomSection(wasm, 'contractspecv0');
  if (section === undefined) return [];
  try {
    const reader = new cereal.XdrReader(section);
    const enums: ErrorEnumSpec[] = [];
    while (!reader.eof) {
      const entry = xdr.ScSpecEntry.read(reader as unknown as Buffer);
      if (entry.switch().name !== 'scSpecEntryUdtErrorEnumV0') continue;
      const udt = entry.udtErrorEnumV0();
      enums.push({
        name: udt.name().toString(),
        cases: udt.cases().map((item) => ({
          name: item.name().toString(),
          value: item.value(),
          ...(item.doc().toString() ? { doc: item.doc().toString() } : {}),
        })),
      });
    }
    return enums;
  } catch {
    return [];
  }
}

function enrichError(frame: TraceFrame, enums: readonly ErrorEnumSpec[]): void {
  if (frame.errorType !== 'Contract' || frame.errorContractCode === undefined) return;
  for (const spec of enums) {
    const matched = spec.cases.find((item) => item.value === frame.errorContractCode);
    if (matched !== undefined) {
      frame.errorName = `${spec.name}::${matched.name}`;
      return;
    }
  }
}

function frameFromEvent(
  diagnostic: xdr.DiagnosticEvent,
  enums: readonly ErrorEnumSpec[],
): DecodedDiagnosticEvent {
  const event = diagnostic.event();
  const body = event.body().v0();
  const topics = body.topics();
  const data = body.data();
  const topic = symbolOf(topics[0]) ?? 'event';
  const inSuccessful = diagnostic.inSuccessfulContractCall();
  const eventContract = event.contractId();
  const contractStr =
    eventContract !== undefined && eventContract !== null
      ? (() => {
          try {
            return Address.fromScAddress(
              xdr.ScAddress.scAddressTypeContract(eventContract as unknown as xdr.Hash),
            ).toString();
          } catch {
            return undefined;
          }
        })()
      : undefined;

  const frame: TraceFrame = {
    kind: 'other',
    depth: 0,
    inSuccessfulContractCall: inSuccessful,
    ...(contractStr !== undefined ? { contractId: contractStr } : {}),
  };

  if (topic === 'fn_call') {
    frame.kind = 'fn_call';
    const second = topics[1];
    if (second !== undefined && second.switch().name === 'scvAddress') {
      try {
        frame.contractId = Address.fromScAddress(second.address()).toString();
      } catch {
        // keep event contract
      }
    }
    try {
      const dataVec = data.vec() ?? [];
      const fnName = symbolOf(dataVec[0] ?? undefined);
      if (fnName !== undefined) frame.functionName = fnName;
      const argsVal = dataVec[1];
      if (argsVal !== undefined && argsVal.switch().name === 'scvVec') {
        frame.args = (argsVal.vec() ?? []).map((item) => summarizeScVal(item));
      } else if (argsVal !== undefined) {
        frame.args = [summarizeScVal(argsVal)];
      } else if (dataVec.length > 1) {
        frame.args = dataVec.slice(1).map((item) => summarizeScVal(item));
      }
    } catch {
      frame.raw = summarizeScVal(data);
    }
  } else if (topic === 'fn_return') {
    frame.kind = 'fn_return';
    const second = topics[1];
    if (second !== undefined && second.switch().name === 'scvAddress') {
      try {
        frame.contractId = Address.fromScAddress(second.address()).toString();
      } catch {
        // keep event contract
      }
    }
    try {
      const dataVec = data.vec() ?? [];
      const fnName = symbolOf(dataVec[0] ?? undefined);
      if (fnName !== undefined) frame.functionName = fnName;
      if (dataVec.length > 1 && dataVec[1] !== undefined) {
        frame.returnValue = summarizeScVal(dataVec[1]);
      }
    } catch {
      frame.raw = summarizeScVal(data);
    }
  } else if (topic === 'error') {
    frame.kind = 'error';
    try {
      if (data.switch().name === 'scvError') {
        Object.assign(frame, parseScError(data.error()));
      } else if (data.switch().name === 'scvVec') {
        const items = data.vec() ?? [];
        const first = items[0];
        const second = items[1];
        if (first !== undefined && first.switch().name === 'scvU32') {
          frame.errorType = `type_${first.u32()}`;
        }
        if (second !== undefined && second.switch().name === 'scvError') {
          Object.assign(frame, parseScError(second.error()));
        } else if (second !== undefined && second.switch().name === 'scvU32') {
          frame.errorContractCode = second.u32();
          if (frame.errorType === undefined) frame.errorType = 'Contract';
        }
      }
      enrichError(frame, enums);
    } catch {
      frame.raw = summarizeScVal(data);
    }
  } else if (topic === 'contract_event') {
    frame.kind = 'contract_event';
  } else if (topic === 'core_metrics') {
    frame.kind = 'core_metrics';
  } else if (event.type().name === 'contract' || event.type().name === 'diagnostic') {
    frame.kind = 'contract_event';
    frame.functionName = topic;
  } else {
    frame.kind = 'other';
    frame.functionName = topic;
  }

  return {
    topic,
    ...(contractStr !== undefined ? { contractId: contractStr } : {}),
    inSuccessfulContractCall: inSuccessful,
    frame,
  };
}

export interface DecodeTraceOptions {
  /** Contract WASM bytes used to map custom contract error codes. */
  specWasm?: Buffer;
  /** Alternatively, pre-parsed error enum definitions. */
  errorEnums?: ErrorEnumSpec[];
}

/**
 * Decodes raw base64 `DiagnosticEvent` payloads into a reconstructed call
 * stack. Malformed entries are recorded in `errors` instead of throwing.
 */
export function decodeTrace(
  events: readonly string[],
  options: DecodeTraceOptions = {},
): TraceReport {
  const enums =
    options.errorEnums ??
    (options.specWasm !== undefined ? parseErrorEnumSpec(options.specWasm) : []);
  const frames: TraceFrame[] = [];
  const roots: TraceFrame[] = [];
  const stack: TraceFrame[] = [];
  const errors: string[] = [];
  let failedLeaf: TraceFrame | undefined;

  for (const raw of events) {
    let diagnostic: xdr.DiagnosticEvent;
    try {
      diagnostic = xdr.DiagnosticEvent.fromXDR(raw, 'base64');
    } catch (error) {
      errors.push(error instanceof Error ? error.message : 'Malformed diagnostic event.');
      continue;
    }
    const decoded = frameFromEvent(diagnostic, enums);
    const frame = decoded.frame;

    if (frame.kind === 'fn_call') {
      frame.depth = stack.length;
      const parent = stack[stack.length - 1];
      if (parent !== undefined) {
        parent.children = parent.children ?? [];
        parent.children.push(frame);
      } else {
        roots.push(frame);
      }
      stack.push(frame);
      frames.push(frame);
    } else if (frame.kind === 'fn_return') {
      const depth = Math.max(stack.length - 1, 0);
      frame.depth = depth;
      stack.pop();
      frames.push(frame);
    } else if (frame.kind === 'error') {
      frame.depth = stack.length;
      const parent = stack[stack.length - 1];
      if (parent !== undefined) {
        parent.children = parent.children ?? [];
        parent.children.push(frame);
      } else {
        roots.push(frame);
      }
      failedLeaf = frame;
      frames.push(frame);
    } else {
      frame.depth = stack.length;
      const parent = stack[stack.length - 1];
      if (parent !== undefined) {
        parent.children = parent.children ?? [];
        parent.children.push(frame);
      } else {
        roots.push(frame);
      }
      frames.push(frame);
    }
  }

  return {
    frames,
    roots,
    ...(failedLeaf !== undefined ? { failedLeaf } : {}),
    eventCount: events.length,
    errors,
  };
}

export interface RenderTraceOptions {
  color?: boolean;
}

function paint(text: string, code: string, color: boolean): string {
  return color ? `\u001b[${code}m${text}\u001b[0m` : text;
}

function describeFrame(frame: TraceFrame): string {
  if (frame.kind === 'fn_call') {
    const target = frame.contractId ?? 'contract';
    const args = frame.args && frame.args.length > 0 ? `(${frame.args.join(', ')})` : '()';
    return `call ${target}.${frame.functionName ?? '?'}${args}`;
  }
  if (frame.kind === 'fn_return') {
    const value = frame.returnValue !== undefined ? ` -> ${frame.returnValue}` : '';
    return `return ${frame.functionName ?? '?'}${value}`;
  }
  if (frame.kind === 'error') {
    const code =
      frame.errorContractCode !== undefined
        ? `Contract(${frame.errorContractCode})`
        : [frame.errorType, frame.errorCode].filter(Boolean).join(' ');
    const name = frame.errorName !== undefined ? ` [${frame.errorName}]` : '';
    return `error ${code}${name}`.trim();
  }
  if (frame.kind === 'core_metrics') return 'core_metrics';
  if (frame.kind === 'contract_event') {
    return `event ${frame.functionName ?? ''}`.trim();
  }
  return frame.functionName ?? frame.kind;
}

/** Renders the trace as an indented, optionally colored, terminal stack. */
export function renderTraceText(report: TraceReport, options: RenderTraceOptions = {}): string {
  const color = options.color ?? false;
  const lines: string[] = [];
  for (const frame of report.frames) {
    const indent = '  '.repeat(frame.depth);
    const text = describeFrame(frame);
    if (frame.kind === 'error') {
      lines.push(`${indent}${paint(`✗ ${text}`, '31', color)}`);
    } else if (frame.kind === 'fn_call') {
      lines.push(`${indent}${paint(`→ ${text}`, '36', color)}`);
    } else if (frame.kind === 'fn_return') {
      lines.push(`${indent}${paint(`← ${text}`, '32', color)}`);
    } else {
      lines.push(`${indent}· ${text}`);
    }
  }
  return lines.join('\n');
}

/** Machine-readable crash report. */
export function reportToJson(report: TraceReport): Record<string, unknown> {
  return {
    eventCount: report.eventCount,
    errors: report.errors,
    failedLeaf:
      report.failedLeaf === undefined
        ? null
        : {
            contractId: report.failedLeaf.contractId ?? null,
            errorType: report.failedLeaf.errorType ?? null,
            errorCode: report.failedLeaf.errorCode ?? null,
            errorContractCode: report.failedLeaf.errorContractCode ?? null,
            errorName: report.failedLeaf.errorName ?? null,
          },
    frames: report.frames.map((frame) => ({
      kind: frame.kind,
      depth: frame.depth,
      contractId: frame.contractId ?? null,
      functionName: frame.functionName ?? null,
      args: frame.args ?? null,
      returnValue: frame.returnValue ?? null,
      errorType: frame.errorType ?? null,
      errorCode: frame.errorCode ?? null,
      errorContractCode: frame.errorContractCode ?? null,
      errorName: frame.errorName ?? null,
    })),
  };
}

export const diagnosticTraceRules: Rule[] = [
  {
    id: TRACE_DECODE_RULE,
    category: 'network',
    severity: 'info',
    description:
      'Soroban diagnostic event traces expose the failing contract, function, and host error code',
    run() {},
  },
];

export function diagnosticFromReport(report: TraceReport): Diagnostic | undefined {
  if (report.failedLeaf === undefined) return undefined;
  const leaf = report.failedLeaf;
  const where = leaf.contractId ?? 'unknown contract';
  const err =
    leaf.errorName ??
    (leaf.errorContractCode !== undefined
      ? `Contract(${leaf.errorContractCode})`
      : `${leaf.errorType ?? 'error'} ${leaf.errorCode ?? ''}`.trim());
  return {
    rule: TRACE_DECODE_RULE,
    severity: 'info',
    category: 'network',
    message: `Soroban diagnostic trace failed in ${where} with ${err}`,
  };
}

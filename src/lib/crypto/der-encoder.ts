import { encodeDerLength } from "@/lib/crypto/asn1";

export function concatUint8Arrays(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

export function derTag(tag: number, content: Uint8Array): Uint8Array {
  const len = encodeDerLength(content.length);
  const out = new Uint8Array(1 + len.length + content.length);
  out[0] = tag;
  out.set(len, 1);
  out.set(content, 1 + len.length);
  return out;
}

export function derSequence(items: Uint8Array[]): Uint8Array {
  return derTag(0x30, concatUint8Arrays(items));
}

function compareDerLex(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

export function derSet(items: Uint8Array[]): Uint8Array {
  const sorted = [...items].sort(compareDerLex);
  return derTag(0x31, concatUint8Arrays(sorted));
}

export function derContext(
  tagNumber: number,
  content: Uint8Array,
  constructed = true,
): Uint8Array {
  const tagByte = (constructed ? 0xa0 : 0x80) | (tagNumber & 0x1f);
  return derTag(tagByte, content);
}

export function derBoolean(value: boolean): Uint8Array {
  return derTag(0x01, new Uint8Array([value ? 0xff : 0x00]));
}

export function derNull(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

export function derIntegerFromBytes(raw: Uint8Array): Uint8Array {
  // Strip redundant leading 0x00 bytes (keep at least one byte).
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0x00) {
    start += 1;
  }
  const trimmed = raw.subarray(start);
  // Prepend 0x00 if MSB is set so DER treats the integer as positive.
  if (trimmed.length > 0 && (trimmed[0] & 0x80) !== 0) {
    const padded = new Uint8Array(trimmed.length + 1);
    padded[0] = 0x00;
    padded.set(trimmed, 1);
    return derTag(0x02, padded);
  }
  return derTag(0x02, trimmed);
}

export function derSmallInteger(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error("derSmallInteger only supports non-negative integers.");
  }
  if (value === 0) {
    return derTag(0x02, new Uint8Array([0x00]));
  }
  const bytes: number[] = [];
  let n = value;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return derIntegerFromBytes(new Uint8Array(bytes));
}

export function derOctetString(bytes: Uint8Array): Uint8Array {
  return derTag(0x04, bytes);
}

export function derBitString(bytes: Uint8Array, unusedBits = 0): Uint8Array {
  const payload = new Uint8Array(bytes.length + 1);
  payload[0] = unusedBits;
  payload.set(bytes, 1);
  return derTag(0x03, payload);
}

function encodeOidArc(value: number): number[] {
  if (value === 0) {
    return [0];
  }
  const out: number[] = [];
  let v = value;
  out.unshift(v & 0x7f);
  v = Math.floor(v / 128);
  while (v > 0) {
    out.unshift((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  return out;
}

export function derOid(oid: string): Uint8Array {
  const arcs = oid.split(".").map((part) => Number(part));
  if (arcs.length < 2 || arcs.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`Invalid OID string: ${oid}`);
  }
  const bytes: number[] = [arcs[0] * 40 + arcs[1]];
  for (let i = 2; i < arcs.length; i += 1) {
    bytes.push(...encodeOidArc(arcs[i]));
  }
  return derTag(0x06, new Uint8Array(bytes));
}

export function derUtf8String(value: string): Uint8Array {
  return derTag(0x0c, new TextEncoder().encode(value));
}

export function derPrintableString(value: string): Uint8Array {
  return derTag(0x13, new TextEncoder().encode(value));
}

export function derIa5String(value: string): Uint8Array {
  return derTag(0x16, new TextEncoder().encode(value));
}

export function derUtcTime(date: Date): Uint8Array {
  const pad2 = (n: number) => String(n).padStart(2, "0");
  const yy = pad2(date.getUTCFullYear() % 100);
  const mm = pad2(date.getUTCMonth() + 1);
  const dd = pad2(date.getUTCDate());
  const hh = pad2(date.getUTCHours());
  const min = pad2(date.getUTCMinutes());
  const ss = pad2(date.getUTCSeconds());
  return derTag(0x17, new TextEncoder().encode(`${yy}${mm}${dd}${hh}${min}${ss}Z`));
}

export function derAlgorithmIdentifier(
  oid: string,
  params?: Uint8Array | null,
): Uint8Array {
  if (params === undefined) {
    return derSequence([derOid(oid)]);
  }
  return derSequence([derOid(oid), params ?? derNull()]);
}

/**
 * Converts a fixed-width IEEE P1363 ECDSA signature (`r || s`) from Web Crypto
 * into ASN.1 DER `SEQUENCE { r INTEGER, s INTEGER }` required by X.509 and CMS.
 */
export function ieeeP1363ToDerEcdsa(
  rawSignature: Uint8Array,
  componentLength: number,
): Uint8Array {
  if (rawSignature.length !== componentLength * 2) {
    throw new Error(
      `Expected ${componentLength * 2}-byte IEEE P1363 ECDSA signature, got ${rawSignature.length}.`,
    );
  }
  const r = rawSignature.subarray(0, componentLength);
  const s = rawSignature.subarray(componentLength, componentLength * 2);
  return derSequence([derIntegerFromBytes(r), derIntegerFromBytes(s)]);
}

export function derToPem(der: Uint8Array, label: string): string {
  let binary = "";
  for (let i = 0; i < der.length; i += 1) {
    binary += String.fromCharCode(der[i]);
  }
  const base64 = btoa(binary);
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

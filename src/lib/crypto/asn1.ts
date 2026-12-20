export interface Asn1Node {
  /** Tag class: 0=universal, 1=application, 2=context-specific, 3=private */
  tagClass: number;
  constructed: boolean;
  tagNumber: number;
  /** Raw full tag byte (valid for single-octet tags; preserved for DER re-tagging). */
  rawTag: number;
  /** Byte offset of the start of the TLV header within `source`. */
  start: number;
  /** Byte offset of the start of the value bytes within `source`. */
  valueStart: number;
  /** Byte offset of the end of the value bytes within `source`. */
  valueEnd: number;
  /** Byte offset immediately after the TLV (includes EOC for indefinite length). */
  end: number;
  indefiniteLength: boolean;
  /** Underlying buffer reference. */
  source: Uint8Array;
  children: Asn1Node[];
}

export class Asn1ParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Asn1ParseError";
  }
}

const MAX_ASN1_DEPTH = 64;

export function parseAsn1(
  bytes: Uint8Array,
  offset = 0,
  endOffset = bytes.length,
  depth = 0,
): Asn1Node {
  if (depth > MAX_ASN1_DEPTH) {
    throw new Asn1ParseError("ASN.1 nesting depth exceeded maximum limit.");
  }
  if (offset < 0 || offset >= endOffset || endOffset > bytes.length) {
    throw new Asn1ParseError("Unexpected end of ASN.1 data.");
  }

  const start = offset;
  const firstTagByte = bytes[offset];
  const tagClass = (firstTagByte >> 6) & 0x03;
  const constructed = (firstTagByte & 0x20) !== 0;
  let tagNumber = firstTagByte & 0x1f;
  offset += 1;

  if (tagNumber === 0x1f) {
    // High-tag-number form
    tagNumber = 0;
    let foundEnd = false;
    while (offset < endOffset) {
      const b = bytes[offset];
      offset += 1;
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) {
        foundEnd = true;
        break;
      }
    }
    if (!foundEnd) {
      throw new Asn1ParseError("Truncated ASN.1 high tag number.");
    }
  }

  if (offset >= endOffset) {
    throw new Asn1ParseError("Truncated ASN.1 length byte.");
  }

  const lengthByte = bytes[offset];
  offset += 1;

  let indefiniteLength = false;
  let valueStart = offset;
  let valueEnd = offset;
  let end = offset;

  if (lengthByte === 0x80) {
    if (!constructed) {
      throw new Asn1ParseError(
        "Indefinite length is only valid for constructed ASN.1 types.",
      );
    }
    indefiniteLength = true;
    valueStart = offset;

    const children: Asn1Node[] = [];
    while (offset < endOffset) {
      if (
        offset + 1 < endOffset &&
        bytes[offset] === 0x00 &&
        bytes[offset + 1] === 0x00
      ) {
        valueEnd = offset;
        end = offset + 2;
        return {
          tagClass,
          constructed,
          tagNumber,
          rawTag: firstTagByte,
          start,
          valueStart,
          valueEnd,
          end,
          indefiniteLength,
          source: bytes,
          children,
        };
      }
      const child = parseAsn1(bytes, offset, endOffset, depth + 1);
      children.push(child);
      offset = child.end;
    }

    throw new Asn1ParseError("Unterminated indefinite-length ASN.1 element.");
  }

  let length = 0;
  if ((lengthByte & 0x80) === 0) {
    length = lengthByte;
  } else {
    const numLengthOctets = lengthByte & 0x7f;
    if (numLengthOctets === 0 || numLengthOctets > 6) {
      const tagHex = firstTagByte.toString(16).padStart(2, "0").toUpperCase();
      const lenHex = lengthByte.toString(16).padStart(2, "0").toUpperCase();
      const preview = bytesToHex(bytes.subarray(0, Math.min(16, bytes.length))).toUpperCase();
      throw new Asn1ParseError(
        `Invalid ASN.1 definite length encoding (tag 0x${tagHex}, len 0x${lenHex} at offset ${start}, depth ${depth}; head: ${preview}).`,
      );
    }
    if (offset + numLengthOctets > endOffset) {
      throw new Asn1ParseError("Truncated ASN.1 multi-byte length.");
    }
    for (let i = 0; i < numLengthOctets; i += 1) {
      length = length * 256 + bytes[offset + i];
    }
    offset += numLengthOctets;
  }

  valueStart = offset;
  valueEnd = valueStart + length;
  end = valueEnd;

  if (valueEnd > endOffset) {
    throw new Asn1ParseError(
      `ASN.1 element length (${length}) exceeds remaining buffer (${endOffset - valueStart}).`,
    );
  }

  const children: Asn1Node[] = [];
  if (constructed) {
    let cursor = valueStart;
    while (cursor < valueEnd) {
      const child = parseAsn1(bytes, cursor, valueEnd, depth + 1);
      children.push(child);
      cursor = child.end;
    }
  }

  return {
    tagClass,
    constructed,
    tagNumber,
    rawTag: firstTagByte,
    start,
    valueStart,
    valueEnd,
    end,
    indefiniteLength,
    source: bytes,
    children,
  };
}

export function getRawBytes(node: Asn1Node): Uint8Array {
  return node.source.slice(node.start, node.end);
}

export function getValueBytes(node: Asn1Node): Uint8Array {
  if (!node.constructed) {
    return node.source.slice(node.valueStart, node.valueEnd);
  }
  // For constructed primitive-wrapping types (e.g., BER constructed OCTET STRING),
  // concatenate leaf value bytes.
  const parts: Uint8Array[] = [];
  let total = 0;
  for (const child of node.children) {
    const part = getValueBytes(child);
    parts.push(part);
    total += part.length;
  }
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const part of parts) {
    merged.set(part, pos);
    pos += part.length;
  }
  return merged;
}

export function getBitStringBytes(node: Asn1Node): Uint8Array {
  if (node.tagClass !== 0 || node.tagNumber !== 3) {
    throw new Asn1ParseError("Expected ASN.1 BIT STRING.");
  }
  const val = getValueBytes(node);
  if (val.length === 0) {
    return new Uint8Array(0);
  }
  // First octet is the number of unused bits in the final octet.
  return val.slice(1);
}

export function getOctetStringBytes(node: Asn1Node): Uint8Array {
  if (node.tagClass !== 0 || node.tagNumber !== 4) {
    throw new Asn1ParseError("Expected ASN.1 OCTET STRING.");
  }
  return getValueBytes(node);
}

export function decodeOid(node: Asn1Node): string {
  if (node.tagClass !== 0 || node.tagNumber !== 6) {
    throw new Asn1ParseError("Expected ASN.1 OBJECT IDENTIFIER.");
  }
  const bytes = node.source.subarray(node.valueStart, node.valueEnd);
  if (bytes.length === 0) {
    throw new Asn1ParseError("Empty ASN.1 OID.");
  }

  const firstByte = bytes[0];
  const firstArc = Math.min(2, Math.floor(firstByte / 40));
  const secondArc = firstByte - firstArc * 40;
  const arcs: number[] = [firstArc, secondArc];

  let value = 0;
  let inArc = false;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i];
    inArc = true;
    value = value * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(value);
      value = 0;
      inArc = false;
    }
  }
  if (inArc) {
    throw new Asn1ParseError("Truncated ASN.1 OID subidentifier.");
  }

  return arcs.join(".");
}

export function decodeIntegerHex(node: Asn1Node): string {
  if (node.tagClass !== 0 || node.tagNumber !== 2) {
    throw new Asn1ParseError("Expected ASN.1 INTEGER.");
  }
  const bytes = node.source.subarray(node.valueStart, node.valueEnd);
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0x00) {
    start += 1;
  }
  return bytesToHex(bytes.subarray(start)).toUpperCase();
}

export function decodeIntegerNumber(node: Asn1Node): number {
  if (node.tagClass !== 0 || node.tagNumber !== 2) {
    throw new Asn1ParseError("Expected ASN.1 INTEGER.");
  }
  const bytes = node.source.subarray(node.valueStart, node.valueEnd);
  let result = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    result = result * 256 + bytes[i];
  }
  return result;
}

export function decodeBoolean(node: Asn1Node): boolean {
  if (node.tagClass !== 0 || node.tagNumber !== 1) {
    throw new Asn1ParseError("Expected ASN.1 BOOLEAN.");
  }
  const bytes = node.source.subarray(node.valueStart, node.valueEnd);
  return bytes.length > 0 && bytes[0] !== 0x00;
}

export function decodeAsn1String(node: Asn1Node): string {
  const bytes = node.source.subarray(node.valueStart, node.valueEnd);
  // BMPString (UTF-16BE)
  if (node.tagClass === 0 && node.tagNumber === 30) {
    let out = "";
    for (let i = 0; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  // UniversalString (UTF-32BE)
  if (node.tagClass === 0 && node.tagNumber === 28) {
    let out = "";
    for (let i = 0; i + 3 < bytes.length; i += 4) {
      const codePoint =
        ((bytes[i] << 24) >>> 0) +
        (bytes[i + 1] << 16) +
        (bytes[i + 2] << 8) +
        bytes[i + 3];
      out += String.fromCodePoint(codePoint);
    }
    return out;
  }
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return Array.from(bytes)
      .map((b) => String.fromCharCode(b))
      .join("");
  }
}

export function decodeAsn1Time(node: Asn1Node): Date | null {
  const raw = decodeAsn1String(node).trim();

  // UTCTime: YYMMDDHHMM[SS]Z or ±HHMM
  if (node.tagClass === 0 && node.tagNumber === 23) {
    const match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})?$/.exec(
      raw,
    );
    if (!match) {
      return null;
    }
    const yy = Number(match[1]);
    // RFC 5280 §4.1.2.5.1: 00-49 -> 2000-2049, 50-99 -> 1950-1999
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return parseDateParts(
      year,
      Number(match[2]),
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
      Number(match[6] ?? "0"),
      match[7] ?? "Z",
    );
  }

  // GeneralizedTime: YYYYMMDDHHMM[SS][.fff]Z or ±HHMM
  if (node.tagClass === 0 && node.tagNumber === 24) {
    const match =
      /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?(Z|[+-]\d{4})?$/.exec(
        raw,
      );
    if (!match) {
      return null;
    }
    return parseDateParts(
      Number(match[1]),
      Number(match[2]),
      Number(match[3]),
      Number(match[4]),
      Number(match[5]),
      Number(match[6] ?? "0"),
      match[7] ?? "Z",
    );
  }

  return null;
}

function parseDateParts(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  tz: string,
): Date | null {
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }

  let utcMs = Date.UTC(year, month - 1, day, hour, minute, second);
  if (tz !== "Z" && tz.length === 5) {
    const sign = tz[0] === "+" ? -1 : 1;
    const offsetHours = Number(tz.slice(1, 3));
    const offsetMinutes = Number(tz.slice(3, 5));
    utcMs += sign * (offsetHours * 60 + offsetMinutes) * 60 * 1000;
  }

  const date = new Date(utcMs);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function encodeDerLength(length: number): Uint8Array {
  if (length < 0x80) {
    return new Uint8Array([length]);
  }
  const bytes: number[] = [];
  let temp = length;
  while (temp > 0) {
    bytes.unshift(temp & 0xff);
    temp = Math.floor(temp / 256);
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

/**
 * Re-encodes CMS `signedAttrs` (tagged [0] IMPLICIT) as a SET OF (tag 0x31)
 * per RFC 5652 §5.4 for signature verification.
 * Preserves the original attribute byte order when already definite-length so
 * verification matches signatures generated by real-world PDF signers.
 */
export function encodeSignedAttrsAsDerSet(signedAttrsNode: Asn1Node): Uint8Array {
  if (!signedAttrsNode.indefiniteLength) {
    const content = signedAttrsNode.source.subarray(
      signedAttrsNode.valueStart,
      signedAttrsNode.valueEnd,
    );
    const lengthBytes = encodeDerLength(content.length);
    const result = new Uint8Array(1 + lengthBytes.length + content.length);
    result[0] = 0x31; // SET OF
    result.set(lengthBytes, 1);
    result.set(content, 1 + lengthBytes.length);
    return result;
  }

  const encodedChildren = signedAttrsNode.children.map((child) =>
    getRawBytes(child),
  );
  let totalLength = 0;
  for (const child of encodedChildren) {
    totalLength += child.length;
  }

  const lengthBytes = encodeDerLength(totalLength);
  const result = new Uint8Array(1 + lengthBytes.length + totalLength);
  result[0] = 0x31; // SET OF
  result.set(lengthBytes, 1);

  let offset = 1 + lengthBytes.length;
  for (const child of encodedChildren) {
    result.set(child, offset);
    offset += child.length;
  }

  return result;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function bytesToColonHex(bytes: Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 1) {
    parts.push(bytes[i].toString(16).padStart(2, "0").toUpperCase());
  }
  return parts.join(":");
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function isSequence(node: Asn1Node | undefined): node is Asn1Node {
  return Boolean(node && node.tagClass === 0 && node.tagNumber === 16);
}

export function isSet(node: Asn1Node | undefined): node is Asn1Node {
  return Boolean(node && node.tagClass === 0 && node.tagNumber === 17);
}

export function isContextTag(
  node: Asn1Node | undefined,
  tagNumber: number,
): node is Asn1Node {
  return Boolean(node && node.tagClass === 2 && node.tagNumber === tagNumber);
}

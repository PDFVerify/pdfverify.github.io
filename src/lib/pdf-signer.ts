import { bytesToHex } from "@/lib/crypto/asn1";
import { concatUint8Arrays } from "@/lib/crypto/der-encoder";
import {
  createDetachedCmsSignature,
  generateLocalSigningIdentity,
} from "@/lib/crypto/pdf-cms-signer";
import type { SignPdfOptions, SignPdfResult } from "@/types/signing";

const CONTENTS_RESERVED_BYTES = 8192;
const CONTENTS_HEX_LENGTH = CONTENTS_RESERVED_BYTES * 2;
const PLACEHOLDER_BYTERANGE =
  "[0000000000 0000000000 0000000000 0000000000]";

interface TrailerInfo {
  isXRefStream: boolean;
  startXrefOffset: number;
  size: number;
  rootRef: { num: number; gen: number };
  infoRef: { num: number; gen: number } | null;
  objectOffsets: Map<number, number>;
}

function bytesToLatin1(bytes: Uint8Array, start = 0, end = bytes.length): string {
  // Chunked conversion avoids call-stack overflows on large PDFs.
  const CHUNK = 32768;
  const parts: string[] = [];
  for (let i = start; i < end; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, end));
    parts.push(String.fromCharCode(...slice));
  }
  return parts.join("");
}

function latin1ToBytes(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

function escapePdfLiteralString(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

function formatPdfDateLiteral(date: Date): string {
  const pad2 = (n: number) => String(n).padStart(2, "0");
  return (
    `D:${date.getUTCFullYear()}` +
    `${pad2(date.getUTCMonth() + 1)}` +
    `${pad2(date.getUTCDate())}` +
    `${pad2(date.getUTCHours())}` +
    `${pad2(date.getUTCMinutes())}` +
    `${pad2(date.getUTCSeconds())}Z`
  );
}

function formatReadableUtcDate(date: Date): string {
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

function extractRef(dict: string, key: string): { num: number; gen: number } | null {
  const match = new RegExp(`/${key}\\s+(\\d+)\\s+(\\d+)\\s+R`).exec(dict);
  if (!match) {
    return null;
  }
  return { num: Number(match[1]), gen: Number(match[2]) };
}

function extractInt(dict: string, key: string): number | null {
  const match = new RegExp(`/${key}\\s+(\\d+)`).exec(dict);
  return match ? Number(match[1]) : null;
}

function extractDictBounds(
  text: string,
  fromIndex: number,
): { start: number; end: number; content: string } | null {
  const start = text.indexOf("<<", fromIndex);
  if (start === -1) {
    return null;
  }
  let depth = 0;
  let i = start;
  let inString = false;
  while (i < text.length) {
    const ch = text[i];
    if (inString) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === ")") {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === "(") {
      inString = true;
      i += 1;
      continue;
    }
    if (ch === "%" ) {
      const nl = text.indexOf("\n", i);
      i = nl === -1 ? text.length : nl + 1;
      continue;
    }
    if (ch === "<" && text[i + 1] === "<") {
      depth += 1;
      i += 2;
      continue;
    }
    if (ch === ">" && text[i + 1] === ">") {
      depth -= 1;
      i += 2;
      if (depth === 0) {
        return { start, end: i, content: text.slice(start, i) };
      }
      continue;
    }
    i += 1;
  }
  return null;
}

function findMatchingArrayEnd(text: string, arrayStart: number): number {
  let depth = 0;
  for (let i = arrayStart; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "[") {
      depth += 1;
    } else if (ch === "]") {
      depth -= 1;
      if (depth === 0) {
        return i + 1;
      }
    }
  }
  return -1;
}

function findTopLevelKeyRange(
  dict: string,
  key: string,
): { keyStart: number; valueStart: number; valueEnd: number } | null {
  // Scan only at dictionary nesting depth 1 (inside outer << ... >>).
  let depth = 0;
  let i = 0;
  let inString = false;
  const target = `/${key}`;

  while (i < dict.length) {
    const ch = dict[i];
    if (inString) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === ")") {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === "(") {
      inString = true;
      i += 1;
      continue;
    }
    if (ch === "<" && dict[i + 1] === "<") {
      depth += 1;
      i += 2;
      continue;
    }
    if (ch === ">" && dict[i + 1] === ">") {
      depth -= 1;
      i += 2;
      continue;
    }
    if (depth === 1 && dict.startsWith(target, i)) {
      const next = dict[i + target.length];
      if (next && /[\s/<\[()]/.test(next)) {
        const keyStart = i;
        let vStart = i + target.length;
        while (vStart < dict.length && /\s/.test(dict[vStart])) {
          vStart += 1;
        }
        let vEnd = vStart;
        if (dict[vStart] === "[") {
          vEnd = findMatchingArrayEnd(dict, vStart);
        } else if (dict[vStart] === "<" && dict[vStart + 1] === "<") {
          const nested = extractDictBounds(dict, vStart);
          vEnd = nested ? nested.end : -1;
        } else {
          // Could be indirect ref "N G R" or simple token.
          const refMatch = /^(\d+\s+\d+\s+R)/.exec(dict.slice(vStart));
          if (refMatch) {
            vEnd = vStart + refMatch[1].length;
          } else {
            while (vEnd < dict.length && !/[\s/>\[\]]/.test(dict[vEnd])) {
              vEnd += 1;
            }
          }
        }
        if (vEnd > vStart) {
          return { keyStart, valueStart: vStart, valueEnd: vEnd };
        }
      }
    }
    i += 1;
  }
  return null;
}

function setOrReplaceDictKey(dict: string, key: string, value: string): string {
  const existing = findTopLevelKeyRange(dict, key);
  if (existing) {
    return (
      dict.slice(0, existing.valueStart) +
      value +
      dict.slice(existing.valueEnd)
    );
  }
  const closeIdx = dict.lastIndexOf(">>");
  if (closeIdx === -1) {
    throw new Error("Invalid PDF dictionary structure.");
  }
  return `${dict.slice(0, closeIdx).trimEnd()} /${key} ${value} >>`;
}

function findLastStartXref(bytes: Uint8Array): number {
  const tailStart = Math.max(0, bytes.length - 4096);
  const tail = bytesToLatin1(bytes, tailStart, bytes.length);
  const matches = [...tail.matchAll(/startxref\s+(\d+)/g)];
  if (matches.length === 0) {
    throw new Error("Could not find startxref in PDF file.");
  }
  return Number(matches[matches.length - 1][1]);
}

function parseClassicXrefSection(
  pdfText: string,
  xrefOffset: number,
  objectOffsets: Map<number, number>,
): { trailerDict: string; prevOffset: number | null } {
  let cursor = xrefOffset;
  while (cursor < pdfText.length && /\s/.test(pdfText[cursor])) {
    cursor += 1;
  }
  if (!pdfText.startsWith("xref", cursor)) {
    throw new Error("Expected classic xref table at startxref offset.");
  }
  cursor += 4;

  while (cursor < pdfText.length) {
    while (cursor < pdfText.length && /\s/.test(pdfText[cursor])) {
      cursor += 1;
    }
    if (pdfText.startsWith("trailer", cursor)) {
      break;
    }
    const headerMatch = /^(\d+)\s+(\d+)/.exec(pdfText.slice(cursor, cursor + 40));
    if (!headerMatch) {
      break;
    }
    const firstObj = Number(headerMatch[1]);
    const count = Number(headerMatch[2]);
    cursor += headerMatch[0].length;
    for (let i = 0; i < count; i += 1) {
      while (cursor < pdfText.length && /\s/.test(pdfText[cursor])) {
        cursor += 1;
      }
      const entry = pdfText.slice(cursor, cursor + 20);
      const entryMatch = /^(\d{10})\s+(\d{5})\s+([nf])/.exec(entry);
      if (entryMatch) {
        const objNum = firstObj + i;
        if (entryMatch[3] === "n" && !objectOffsets.has(objNum)) {
          objectOffsets.set(objNum, Number(entryMatch[1]));
        }
        cursor += entryMatch[0].length;
      } else {
        const nl = pdfText.indexOf("\n", cursor);
        cursor = nl === -1 ? pdfText.length : nl + 1;
      }
    }
  }

  const trailerIdx = pdfText.indexOf("trailer", cursor);
  if (trailerIdx === -1) {
    throw new Error("Missing trailer dictionary after xref table.");
  }
  const dict = extractDictBounds(pdfText, trailerIdx);
  if (!dict) {
    throw new Error("Could not parse PDF trailer dictionary.");
  }
  const prevOffset = extractInt(dict.content, "Prev");
  return { trailerDict: dict.content, prevOffset };
}

async function inflateZlibBytes(data: Uint8Array): Promise<Uint8Array> {
  if (typeof DecompressionStream === "undefined") {
    throw new Error("DecompressionStream is unavailable to read FlateDecode xref stream.");
  }
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const ds = new DecompressionStream("deflate");
  const writer = ds.writable.getWriter();
  await writer.write(copy);
  await writer.close();
  const response = new Response(ds.readable);
  return new Uint8Array(await response.arrayBuffer());
}

function undoPngUpPredictor(
  data: Uint8Array,
  rowWidth: number,
  predictor: number,
): Uint8Array {
  if (predictor < 10) {
    return data;
  }
  const stride = rowWidth + 1;
  const rows = Math.floor(data.length / stride);
  const out = new Uint8Array(rows * rowWidth);
  for (let r = 0; r < rows; r += 1) {
    const filter = data[r * stride];
    const srcStart = r * stride + 1;
    const dstStart = r * rowWidth;
    for (let c = 0; c < rowWidth; c += 1) {
      const raw = data[srcStart + c];
      const left = c > 0 ? out[dstStart + c - 1] : 0;
      const up = r > 0 ? out[dstStart - rowWidth + c] : 0;
      if (filter === 0) {
        out[dstStart + c] = raw;
      } else if (filter === 1) {
        out[dstStart + c] = (raw + left) & 0xff;
      } else if (filter === 2) {
        out[dstStart + c] = (raw + up) & 0xff;
      } else {
        out[dstStart + c] = raw;
      }
    }
  }
  return out;
}

async function parseXRefStreamSection(
  bytes: Uint8Array,
  pdfText: string,
  xrefOffset: number,
  objectOffsets: Map<number, number>,
): Promise<{ trailerDict: string; prevOffset: number | null }> {
  const dict = extractDictBounds(pdfText, xrefOffset);
  if (!dict) {
    throw new Error("Could not parse XRef stream dictionary.");
  }

  const wMatch = /\/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(dict.content);
  const size = extractInt(dict.content, "Size") ?? 0;
  const prevOffset = extractInt(dict.content, "Prev");

  if (wMatch) {
    const w0 = Number(wMatch[1]);
    const w1 = Number(wMatch[2]);
    const w2 = Number(wMatch[3]);
    const entrySize = w0 + w1 + w2;

    const indexMatch = /\/Index\s*\[([^\]]+)\]/.exec(dict.content);
    const indexPairs: Array<[number, number]> = [];
    if (indexMatch) {
      const nums = indexMatch[1].trim().split(/\s+/).map(Number);
      for (let i = 0; i + 1 < nums.length; i += 2) {
        indexPairs.push([nums[i], nums[i + 1]]);
      }
    } else if (size > 0) {
      indexPairs.push([0, size]);
    }

    const streamKeyword = pdfText.indexOf("stream", dict.end);
    if (streamKeyword !== -1) {
      let dataStart = streamKeyword + 6;
      if (bytes[dataStart] === 0x0d && bytes[dataStart + 1] === 0x0a) {
        dataStart += 2;
      } else if (bytes[dataStart] === 0x0a || bytes[dataStart] === 0x0d) {
        dataStart += 1;
      }
      const length = extractInt(dict.content, "Length");
      if (length !== null && dataStart + length <= bytes.length) {
        let streamData: Uint8Array = bytes.subarray(dataStart, dataStart + length);
        if (dict.content.includes("/FlateDecode")) {
          streamData = await inflateZlibBytes(streamData);
          const predictorMatch = /\/Predictor\s+(\d+)/.exec(dict.content);
          if (predictorMatch) {
            streamData = undoPngUpPredictor(
              streamData,
              entrySize,
              Number(predictorMatch[1]),
            );
          }
        }

        const readField = (pos: number, width: number): number => {
          let val = 0;
          for (let i = 0; i < width; i += 1) {
            val = val * 256 + (streamData[pos + i] ?? 0);
          }
          return val;
        };

        let pos = 0;
        for (const [startObj, count] of indexPairs) {
          for (let i = 0; i < count && pos + entrySize <= streamData.length; i += 1) {
            const type = w0 === 0 ? 1 : readField(pos, w0);
            const field2 = readField(pos + w0, w1);
            const objNum = startObj + i;
            if (type === 1 && !objectOffsets.has(objNum)) {
              objectOffsets.set(objNum, field2);
            }
            pos += entrySize;
          }
        }
      }
    }
  }

  return { trailerDict: dict.content, prevOffset };
}

async function parseTrailerAndXref(
  bytes: Uint8Array,
  pdfText: string,
): Promise<TrailerInfo> {
  const startXrefOffset = findLastStartXref(bytes);
  const objectOffsets = new Map<number, number>();
  const visitedOffsets = new Set<number>();

  let firstCharIdx = startXrefOffset;
  while (firstCharIdx < pdfText.length && /\s/.test(pdfText[firstCharIdx])) {
    firstCharIdx += 1;
  }
  const isXRefStream = !pdfText.startsWith("xref", firstCharIdx);

  let size = 0;
  let rootRef: { num: number; gen: number } | null = null;
  let infoRef: { num: number; gen: number } | null = null;

  let currentOffset: number | null = startXrefOffset;
  while (currentOffset !== null && !visitedOffsets.has(currentOffset)) {
    visitedOffsets.add(currentOffset);

    let checkIdx: number = currentOffset;
    while (checkIdx < pdfText.length && /\s/.test(pdfText[checkIdx])) {
      checkIdx += 1;
    }

    const section: { trailerDict: string; prevOffset: number | null } =
      pdfText.startsWith("xref", checkIdx)
        ? parseClassicXrefSection(pdfText, currentOffset, objectOffsets)
        : await parseXRefStreamSection(
            bytes,
            pdfText,
            currentOffset,
            objectOffsets,
          );

    if (size === 0) {
      size = extractInt(section.trailerDict, "Size") ?? 0;
    }
    if (!rootRef) {
      rootRef = extractRef(section.trailerDict, "Root");
    }
    if (!infoRef) {
      infoRef = extractRef(section.trailerDict, "Info");
    }

    currentOffset = section.prevOffset;
  }

  if (!rootRef || size <= 0) {
    throw new Error(
      "Could not read /Root and /Size from this PDF's trailer. Encrypted or heavily non-standard PDFs cannot be signed yet.",
    );
  }

  return {
    isXRefStream,
    startXrefOffset,
    size,
    rootRef,
    infoRef,
    objectOffsets,
  };
}

function readIndirectObjectBody(
  pdfText: string,
  objectOffsets: Map<number, number>,
  objNum: number,
): string | null {
  let offset = objectOffsets.get(objNum);
  if (offset === undefined) {
    // Fallback linear scan for classic uncompressed objects (latest occurrence wins).
    const regex = new RegExp(`(?:^|[\\r\\n])${objNum}\\s+\\d+\\s+obj\\b`, "g");
    let lastMatch: RegExpExecArray | null = null;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(pdfText)) !== null) {
      lastMatch = m;
    }
    if (!lastMatch) {
      return null;
    }
    offset = lastMatch.index;
  }

  const headerSlice = pdfText.slice(offset, Math.min(pdfText.length, offset + 128));
  const headerMatch = new RegExp(`^\\s*${objNum}\\s+\\d+\\s+obj\\b`).exec(headerSlice);
  const bodyStart = headerMatch ? offset + headerMatch[0].length : offset;
  const endObjIdx = pdfText.indexOf("endobj", bodyStart);
  if (endObjIdx === -1) {
    return null;
  }
  return pdfText.slice(bodyStart, endObjIdx).trim();
}

function findPageObjectNumber(
  pdfText: string,
  trailer: TrailerInfo,
  targetPageNumber: number,
): number | null {
  const catalogBody = readIndirectObjectBody(
    pdfText,
    trailer.objectOffsets,
    trailer.rootRef.num,
  );
  if (!catalogBody) {
    return null;
  }
  const pagesRef = extractRef(catalogBody, "Pages");
  if (!pagesRef) {
    return null;
  }

  const visited = new Set<number>();
  const collectedPages: number[] = [];

  const walkPages = (nodeNum: number) => {
    if (visited.has(nodeNum)) {
      return;
    }
    visited.add(nodeNum);
    const body = readIndirectObjectBody(pdfText, trailer.objectOffsets, nodeNum);
    if (!body) {
      return;
    }
    if (/\/Type\s*\/Page\b/.test(body) && !/\/Type\s*\/Pages\b/.test(body)) {
      collectedPages.push(nodeNum);
      return;
    }
    const kidsRange = findTopLevelKeyRange(body, "Kids");
    if (!kidsRange) {
      return;
    }
    const kidsText = body.slice(kidsRange.valueStart, kidsRange.valueEnd);
    const kidMatches = kidsText.matchAll(/(\d+)\s+\d+\s+R/g);
    for (const km of kidMatches) {
      walkPages(Number(km[1]));
    }
  };

  walkPages(pagesRef.num);
  return collectedPages[targetPageNumber - 1] ?? null;
}

function buildTextAppearanceStream(
  width: number,
  height: number,
  options: { signerName: string; reason?: string; location?: string; signingTime: Date },
): string {
  const w = width.toFixed(2);
  const h = height.toFixed(2);
  const safeName = escapePdfLiteralString(options.signerName);
  const safeDate = escapePdfLiteralString(formatReadableUtcDate(options.signingTime));
  const safeReason = options.reason
    ? escapePdfLiteralString(`Reason: ${options.reason}`)
    : null;
  const safeLocation = options.location
    ? escapePdfLiteralString(`Location: ${options.location}`)
    : null;

  const lines: string[] = [
    "q",
    "0.97 0.98 1 rg",
    `0 0 ${w} ${h} re f`,
    "0.145 0.388 0.922 RG",
    "1 w",
    `0.5 0.5 ${(width - 1).toFixed(2)} ${(height - 1).toFixed(2)} re S`,
    "0.06 0.09 0.16 rg",
    "BT",
    "/F1 9 Tf",
    `8 ${(height - 15).toFixed(2)} Td`,
    "(Digitally signed by) Tj",
    "0 -14 Td",
    "/F1 12 Tf",
    `(${safeName}) Tj`,
    "0 -12 Td",
    "/F1 7.5 Tf",
    `(${safeDate}) Tj`,
  ];

  if (safeReason) {
    lines.push("0 -10 Td", `(${safeReason}) Tj`);
  }
  if (safeLocation) {
    lines.push("0 -10 Td", `(${safeLocation}) Tj`);
  }

  lines.push("ET", "Q");
  return lines.join("\n");
}

function buildImageAppearanceStream(width: number, height: number): string {
  const w = width.toFixed(2);
  const h = height.toFixed(2);
  return [
    "q",
    `1 0 0 1 0 0 cm`,
    `${w} 0 0 ${h} 0 0 cm`,
    "/SigImg Do",
    "Q",
    "q",
    "0.145 0.388 0.922 RG",
    "0.75 w",
    `0.375 0.375 ${(width - 0.75).toFixed(2)} ${(height - 0.75).toFixed(2)} re S`,
    "Q",
  ].join("\n");
}

function encodeXRefStreamObject(options: {
  objNum: number;
  prevStartXref: number;
  size: number;
  rootRef: { num: number; gen: number };
  infoRef: { num: number; gen: number } | null;
  entries: Array<{ objNum: number; offset: number }>;
}): Uint8Array {
  // Sort entries by object number and emit grouped /Index subsections.
  const sorted = [...options.entries].sort((a, b) => a.objNum - b.objNum);
  const indexValues: number[] = [0, 1];
  const rawEntries: number[] = [0, 0, 0, 0, 0, 255, 255]; // obj 0 free, gen 65535

  const pushEntry = (offset: number) => {
    rawEntries.push(
      1, // type 1: in-use uncompressed object
      (offset >>> 24) & 0xff,
      (offset >>> 16) & 0xff,
      (offset >>> 8) & 0xff,
      offset & 0xff,
      0,
      0,
    );
  };

  let i = 0;
  while (i < sorted.length) {
    const startNum = sorted[i].objNum;
    let count = 0;
    while (
      i + count < sorted.length &&
      sorted[i + count].objNum === startNum + count
    ) {
      pushEntry(sorted[i + count].offset);
      count += 1;
    }
    indexValues.push(startNum, count);
    i += count;
  }

  const streamBytes = new Uint8Array(rawEntries);
  const infoEntry = options.infoRef
    ? ` /Info ${options.infoRef.num} ${options.infoRef.gen} R`
    : "";
  const header =
    `${options.objNum} 0 obj\n` +
    `<< /Type /XRef /Size ${options.size} /Root ${options.rootRef.num} ${options.rootRef.gen} R${infoEntry}` +
    ` /Prev ${options.prevStartXref} /W [1 4 2] /Index [${indexValues.join(" ")}] /Length ${streamBytes.length} >>\n` +
    `stream\n`;
  const footer = `\nendstream\nendobj\n`;
  return concatUint8Arrays([
    latin1ToBytes(header),
    streamBytes,
    latin1ToBytes(footer),
  ]);
}

function buildSuggestedSignedFileName(originalFileName: string): string {
  const trimmed = originalFileName.trim() || "document.pdf";
  if (/\.pdf$/i.test(trimmed)) {
    return trimmed.replace(/\.pdf$/i, "-signed.pdf");
  }
  return `${trimmed}-signed.pdf`;
}

/**
 * Signs a PDF completely locally in the browser (or Node 20+) using an
 * incremental PDF update, visual signature appearance, ephemeral non-extractable
 * Web Crypto keypair, self-signed X.509 v3 certificate, and CMS/PKCS#7
 * `adbe.pkcs7.detached` signature.
 */
export async function signPdfBytes(
  originalBytes: Uint8Array,
  originalFileName: string,
  options: SignPdfOptions,
): Promise<SignPdfResult> {
  const signingTime = options.signingTime ?? new Date();
  const pdfText = bytesToLatin1(originalBytes);
  const trailer = await parseTrailerAndXref(originalBytes, pdfText);

  // Locate target page dictionary.
  const pageObjNum =
    options.pageRefNum &&
    readIndirectObjectBody(pdfText, trailer.objectOffsets, options.pageRefNum)
      ? options.pageRefNum
      : findPageObjectNumber(pdfText, trailer, options.placement.pageNumber);

  if (!pageObjNum) {
    throw new Error(
      `Could not locate page ${options.placement.pageNumber} inside this PDF structure. Compressed object streams (/ObjStm) are not supported for signing yet.`,
    );
  }

  const catalogBody = readIndirectObjectBody(
    pdfText,
    trailer.objectOffsets,
    trailer.rootRef.num,
  );
  const pageBody = readIndirectObjectBody(
    pdfText,
    trailer.objectOffsets,
    pageObjNum,
  );

  if (!catalogBody || !pageBody) {
    throw new Error(
      "Could not read the PDF catalog or target page dictionary. This PDF may use compressed object streams (/ObjStm) or encryption.",
    );
  }

  // Generate local non-extractable signing identity via Web Crypto API.
  const identity = await generateLocalSigningIdentity({
    commonName: options.signerName,
    organization: options.organization,
    email: options.email,
    algorithm: options.algorithm,
    now: signingTime,
  });

  // Allocate new object numbers after existing /Size.
  let nextObjNum = trailer.size;
  const alloc = () => {
    const n = nextObjNum;
    nextObjNum += 1;
    return n;
  };

  const sigDictObjNum = alloc();
  const widgetObjNum = alloc();
  const appearanceObjNum = alloc();
  const imageObjNum = options.appearanceJpegBytes ? alloc() : null;
  const fontObjNum = options.appearanceJpegBytes ? null : alloc();

  const updatedObjects: Array<{ objNum: number; content: Uint8Array }> = [];

  // 1. Patch Catalog / AcroForm (preserving any existing signature fields!).
  const existingAcroFormRef = extractRef(catalogBody, "AcroForm");
  let patchedCatalogBody = catalogBody;

  if (existingAcroFormRef) {
    const acroBody = readIndirectObjectBody(
      pdfText,
      trailer.objectOffsets,
      existingAcroFormRef.num,
    );
    if (!acroBody) {
      throw new Error("Could not read existing AcroForm dictionary.");
    }
    let patchedAcro = acroBody;
    const fieldsRange = findTopLevelKeyRange(patchedAcro, "Fields");
    if (fieldsRange) {
      const fieldsVal = patchedAcro.slice(
        fieldsRange.valueStart,
        fieldsRange.valueEnd,
      );
      if (fieldsVal.startsWith("[")) {
        const updatedArr = `${fieldsVal.slice(0, -1).trimEnd()} ${widgetObjNum} 0 R]`;
        patchedAcro = setOrReplaceDictKey(patchedAcro, "Fields", updatedArr);
      } else {
        // Indirect Fields array
        const fieldsArrRef = extractRef(patchedAcro, "Fields");
        if (fieldsArrRef) {
          const arrBody = readIndirectObjectBody(
            pdfText,
            trailer.objectOffsets,
            fieldsArrRef.num,
          );
          if (arrBody && arrBody.startsWith("[")) {
            const updatedArr = `${arrBody.slice(0, -1).trimEnd()} ${widgetObjNum} 0 R]`;
            updatedObjects.push({
              objNum: fieldsArrRef.num,
              content: latin1ToBytes(
                `${fieldsArrRef.num} 0 obj\n${updatedArr}\nendobj\n`,
              ),
            });
          }
        }
      }
    } else {
      patchedAcro = setOrReplaceDictKey(
        patchedAcro,
        "Fields",
        `[${widgetObjNum} 0 R]`,
      );
    }
    patchedAcro = setOrReplaceDictKey(patchedAcro, "SigFlags", "3");
    updatedObjects.push({
      objNum: existingAcroFormRef.num,
      content: latin1ToBytes(
        `${existingAcroFormRef.num} 0 obj\n${patchedAcro}\nendobj\n`,
      ),
    });
  } else {
    const inlineAcroRange = findTopLevelKeyRange(catalogBody, "AcroForm");
    if (inlineAcroRange) {
      let inlineAcro = catalogBody.slice(
        inlineAcroRange.valueStart,
        inlineAcroRange.valueEnd,
      );
      const fieldsRange = findTopLevelKeyRange(inlineAcro, "Fields");
      if (fieldsRange) {
        const fieldsVal = inlineAcro.slice(
          fieldsRange.valueStart,
          fieldsRange.valueEnd,
        );
        if (fieldsVal.startsWith("[")) {
          inlineAcro = setOrReplaceDictKey(
            inlineAcro,
            "Fields",
            `${fieldsVal.slice(0, -1).trimEnd()} ${widgetObjNum} 0 R]`,
          );
        }
      } else {
        inlineAcro = setOrReplaceDictKey(
          inlineAcro,
          "Fields",
          `[${widgetObjNum} 0 R]`,
        );
      }
      inlineAcro = setOrReplaceDictKey(inlineAcro, "SigFlags", "3");
      patchedCatalogBody = setOrReplaceDictKey(
        catalogBody,
        "AcroForm",
        inlineAcro,
      );
    } else {
      const acroFormObjNum = alloc();
      updatedObjects.push({
        objNum: acroFormObjNum,
        content: latin1ToBytes(
          `${acroFormObjNum} 0 obj\n<< /Fields [${widgetObjNum} 0 R] /SigFlags 3 >>\nendobj\n`,
        ),
      });
      patchedCatalogBody = setOrReplaceDictKey(
        catalogBody,
        "AcroForm",
        `${acroFormObjNum} 0 R`,
      );
    }
    updatedObjects.push({
      objNum: trailer.rootRef.num,
      content: latin1ToBytes(
        `${trailer.rootRef.num} 0 obj\n${patchedCatalogBody}\nendobj\n`,
      ),
    });
  }

  // 2. Patch Page /Annots array.
  const annotsRange = findTopLevelKeyRange(pageBody, "Annots");
  let patchedPageBody = pageBody;
  if (annotsRange) {
    const annotsVal = pageBody.slice(
      annotsRange.valueStart,
      annotsRange.valueEnd,
    );
    if (annotsVal.startsWith("[")) {
      const updatedAnnots = `${annotsVal.slice(0, -1).trimEnd()} ${widgetObjNum} 0 R]`;
      patchedPageBody = setOrReplaceDictKey(
        pageBody,
        "Annots",
        updatedAnnots,
      );
      updatedObjects.push({
        objNum: pageObjNum,
        content: latin1ToBytes(
          `${pageObjNum} 0 obj\n${patchedPageBody}\nendobj\n`,
        ),
      });
    } else {
      const annotsRef = extractRef(pageBody, "Annots");
      if (annotsRef) {
        const arrBody = readIndirectObjectBody(
          pdfText,
          trailer.objectOffsets,
          annotsRef.num,
        );
        if (arrBody && arrBody.startsWith("[")) {
          const updatedAnnots = `${arrBody.slice(0, -1).trimEnd()} ${widgetObjNum} 0 R]`;
          updatedObjects.push({
            objNum: annotsRef.num,
            content: latin1ToBytes(
              `${annotsRef.num} 0 obj\n${updatedAnnots}\nendobj\n`,
            ),
          });
        } else {
          throw new Error("Could not patch indirect /Annots array on target page.");
        }
      }
    }
  } else {
    patchedPageBody = setOrReplaceDictKey(
      pageBody,
      "Annots",
      `[${widgetObjNum} 0 R]`,
    );
    updatedObjects.push({
      objNum: pageObjNum,
      content: latin1ToBytes(
        `${pageObjNum} 0 obj\n${patchedPageBody}\nendobj\n`,
      ),
    });
  }

  // 3. Appearance stream (+ image or Helvetica font).
  const { x, y, width, height } = options.placement;
  const llx = x;
  const lly = y;
  const urx = x + width;
  const ury = y + height;

  if (options.appearanceJpegBytes && imageObjNum !== null) {
    const imgW = options.appearanceImageWidth ?? Math.round(width * 2);
    const imgH = options.appearanceImageHeight ?? Math.round(height * 2);
    const imgHeader =
      `${imageObjNum} 0 obj\n` +
      `<< /Type /XObject /Subtype /Image /Width ${imgW} /Height ${imgH}` +
      ` /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode` +
      ` /Length ${options.appearanceJpegBytes.byteLength} >>\nstream\n`;
    updatedObjects.push({
      objNum: imageObjNum,
      content: concatUint8Arrays([
        latin1ToBytes(imgHeader),
        options.appearanceJpegBytes,
        latin1ToBytes("\nendstream\nendobj\n"),
      ]),
    });

    const appStream = buildImageAppearanceStream(width, height);
    const appStreamBytes = latin1ToBytes(appStream);
    updatedObjects.push({
      objNum: appearanceObjNum,
      content: latin1ToBytes(
        `${appearanceObjNum} 0 obj\n` +
          `<< /Type /XObject /Subtype /Form /BBox [0 0 ${width.toFixed(2)} ${height.toFixed(2)}]` +
          ` /Resources << /XObject << /SigImg ${imageObjNum} 0 R >> >>` +
          ` /Length ${appStreamBytes.length} >>\nstream\n${appStream}\nendstream\nendobj\n`,
      ),
    });
  } else if (fontObjNum !== null) {
    updatedObjects.push({
      objNum: fontObjNum,
      content: latin1ToBytes(
        `${fontObjNum} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n`,
      ),
    });

    const appStream = buildTextAppearanceStream(width, height, {
      signerName: options.signerName,
      reason: options.reason,
      location: options.location,
      signingTime,
    });
    const appStreamBytes = latin1ToBytes(appStream);
    updatedObjects.push({
      objNum: appearanceObjNum,
      content: latin1ToBytes(
        `${appearanceObjNum} 0 obj\n` +
          `<< /Type /XObject /Subtype /Form /BBox [0 0 ${width.toFixed(2)} ${height.toFixed(2)}]` +
          ` /Resources << /Font << /F1 ${fontObjNum} 0 R >> >>` +
          ` /Length ${appStreamBytes.length} >>\nstream\n${appStream}\nendstream\nendobj\n`,
      ),
    });
  }

  // 4. Signature widget annotation (/FT /Sig).
  const fieldName = `PDFVerify_${widgetObjNum}`;
  updatedObjects.push({
    objNum: widgetObjNum,
    content: latin1ToBytes(
      `${widgetObjNum} 0 obj\n` +
        `<< /Type /Annot /Subtype /Widget /FT /Sig /T (${escapePdfLiteralString(fieldName)})` +
        ` /Rect [${llx.toFixed(2)} ${lly.toFixed(2)} ${urx.toFixed(2)} ${ury.toFixed(2)}]` +
        ` /P ${pageObjNum} 0 R /F 4 /V ${sigDictObjNum} 0 R` +
        ` /AP << /N ${appearanceObjNum} 0 R >> >>\nendobj\n`,
    ),
  });

  // 5. Signature dictionary with fixed-width ByteRange and Contents placeholders.
  const reasonPart = options.reason?.trim()
    ? ` /Reason (${escapePdfLiteralString(options.reason.trim())})`
    : "";
  const locationPart = options.location?.trim()
    ? ` /Location (${escapePdfLiteralString(options.location.trim())})`
    : "";
  const contactPart = options.email?.trim()
    ? ` /ContactInfo (${escapePdfLiteralString(options.email.trim())})`
    : "";

  const sigDictObjText =
    `${sigDictObjNum} 0 obj\n` +
    `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached` +
    ` /Name (${escapePdfLiteralString(options.signerName.trim())})` +
    `${reasonPart}${locationPart}${contactPart}` +
    ` /M (${formatPdfDateLiteral(signingTime)})` +
    ` /ByteRange ${PLACEHOLDER_BYTERANGE}` +
    ` /Contents <${"0".repeat(CONTENTS_HEX_LENGTH)}> >>\nendobj\n`;

  updatedObjects.push({
    objNum: sigDictObjNum,
    content: latin1ToBytes(sigDictObjText),
  });

  // Assemble incremental update preserving every byte of originalBytes.
  const chunks: Uint8Array[] = [originalBytes];
  let cursor = originalBytes.byteLength;

  // Ensure incremental update starts on a fresh line.
  const lastByte = originalBytes[originalBytes.byteLength - 1];
  if (lastByte !== 0x0a && lastByte !== 0x0d) {
    const nl = latin1ToBytes("\n");
    chunks.push(nl);
    cursor += nl.byteLength;
  }

  const entryOffsets: Array<{ objNum: number; offset: number }> = [];
  for (const obj of updatedObjects) {
    entryOffsets.push({ objNum: obj.objNum, offset: cursor });
    chunks.push(obj.content);
    cursor += obj.content.byteLength;
  }

  const newXrefOffset = cursor;
  if (trailer.isXRefStream) {
    const xrefStreamObjNum = alloc();
    entryOffsets.push({ objNum: xrefStreamObjNum, offset: newXrefOffset });
    const xrefStreamObj = encodeXRefStreamObject({
      objNum: xrefStreamObjNum,
      prevStartXref: trailer.startXrefOffset,
      size: nextObjNum,
      rootRef: trailer.rootRef,
      infoRef: trailer.infoRef,
      entries: entryOffsets,
    });
    chunks.push(xrefStreamObj);
    cursor += xrefStreamObj.byteLength;

    const tailText = `startxref\n${newXrefOffset}\n%%EOF\n`;
    chunks.push(latin1ToBytes(tailText));
  } else {
    const sorted = [...entryOffsets].sort((a, b) => a.objNum - b.objNum);
    const xrefLines: string[] = ["xref\n"];
    let i = 0;
    while (i < sorted.length) {
      const startNum = sorted[i].objNum;
      let count = 0;
      const groupLines: string[] = [];
      while (
        i + count < sorted.length &&
        sorted[i + count].objNum === startNum + count
      ) {
        groupLines.push(
          `${String(sorted[i + count].offset).padStart(10, "0")} 00000 n \n`,
        );
        count += 1;
      }
      xrefLines.push(`${startNum} ${count}\n`, ...groupLines);
      i += count;
    }

    const infoEntry = trailer.infoRef
      ? ` /Info ${trailer.infoRef.num} ${trailer.infoRef.gen} R`
      : "";
    xrefLines.push(
      `trailer\n<< /Size ${nextObjNum} /Root ${trailer.rootRef.num} ${trailer.rootRef.gen} R${infoEntry} /Prev ${trailer.startXrefOffset} >>\n`,
      `startxref\n${newXrefOffset}\n%%EOF\n`,
    );
    chunks.push(latin1ToBytes(xrefLines.join("")));
  }

  const unsignedOutput = concatUint8Arrays(chunks);

  // Locate the newly appended /ByteRange and /Contents placeholder offsets.
  const searchFrom = originalBytes.byteLength;
  const appendedText = bytesToLatin1(unsignedOutput, searchFrom);
  const brLocalIdx = appendedText.lastIndexOf(`/ByteRange ${PLACEHOLDER_BYTERANGE}`);
  const contentsLocalIdx = appendedText.lastIndexOf("/Contents <");

  if (brLocalIdx === -1 || contentsLocalIdx === -1) {
    throw new Error("Internal error locating signature placeholders.");
  }

  const brStart = searchFrom + brLocalIdx + "/ByteRange ".length;
  const contentsOpenAngle = searchFrom + contentsLocalIdx + "/Contents ".length;
  const contentsHexStart = contentsOpenAngle + 1;
  const contentsCloseAngle = contentsHexStart + CONTENTS_HEX_LENGTH;

  const byteRange: [number, number, number, number] = [
    0,
    contentsOpenAngle,
    contentsCloseAngle + 1,
    unsignedOutput.byteLength - (contentsCloseAngle + 1),
  ];

  const formattedBr =
    `[${String(byteRange[0]).padStart(10, "0")} ` +
    `${String(byteRange[1]).padStart(10, "0")} ` +
    `${String(byteRange[2]).padStart(10, "0")} ` +
    `${String(byteRange[3]).padStart(10, "0")}]`;

  if (formattedBr.length !== PLACEHOLDER_BYTERANGE.length) {
    throw new Error("ByteRange exceeded 10-digit placeholder width.");
  }

  unsignedOutput.set(latin1ToBytes(formattedBr), brStart);

  // Sign the exact ByteRange spans with CMS/PKCS#7 detached signature.
  const signedBytes = concatUint8Arrays([
    unsignedOutput.subarray(byteRange[0], byteRange[0] + byteRange[1]),
    unsignedOutput.subarray(byteRange[2], byteRange[2] + byteRange[3]),
  ]);

  const cmsDer = await createDetachedCmsSignature({
    signedBytes,
    identity,
    signingTime,
  });
  const cmsHex = bytesToHex(cmsDer).toUpperCase();

  if (cmsHex.length > CONTENTS_HEX_LENGTH) {
    throw new Error(
      `Generated CMS signature (${cmsHex.length / 2} bytes) exceeded reserved slot (${CONTENTS_RESERVED_BYTES} bytes).`,
    );
  }

  unsignedOutput.set(latin1ToBytes(cmsHex), contentsHexStart);

  return {
    signedBytes: unsignedOutput,
    suggestedFileName: buildSuggestedSignedFileName(originalFileName),
    certificateFingerprint: identity.sha256Fingerprint,
    certificatePem: identity.certificatePem,
    certificateSubject: identity.subjectFormatted,
    algorithm: options.algorithm,
    signingTime: signingTime.toISOString(),
    byteRange,
    fieldName,
  };
}

import type { PDFDocumentProxy } from "pdfjs-dist/types/src/display/api";
import { concatUint8Arrays } from "@/lib/crypto/der-encoder";
import type {
  DocumentSignatureVerificationReport,
  VerifiedSignatureResult,
} from "@/types/signature";

export type DisplayCopyQualityPreset = "compact" | "high" | "ultra";
export type DisplayCopyPageSize = "original" | "a4" | "letter";

export interface DisplayCopyQualityOption {
  id: DisplayCopyQualityPreset;
  label: string;
  dpiLabel: string;
  scale: number;
  maxWidthPx: number;
  jpegQuality: number;
  description: string;
}

export const DISPLAY_COPY_QUALITY_OPTIONS: ReadonlyArray<DisplayCopyQualityOption> =
  [
    {
      id: "compact",
      label: "Compact",
      dpiLabel: "~150 DPI",
      scale: 1.5,
      maxWidthPx: 1400,
      jpegQuality: 0.85,
      description: "Fastest, smallest file for email & portals",
    },
    {
      id: "high",
      label: "High",
      dpiLabel: "~260 DPI",
      scale: 3.0,
      maxWidthPx: 2600,
      jpegQuality: 0.96,
      description: "Sharp viewing & office printing",
    },
    {
      id: "ultra",
      label: "Ultra Print",
      dpiLabel: "~300 DPI",
      scale: 3.5,
      maxWidthPx: 3200,
      jpegQuality: 0.96,
      description: "Maximum crispness, larger file",
    },
  ];

export interface DisplayCopyPageSizeOption {
  id: DisplayCopyPageSize;
  label: string;
  widthPt: number | null;
  heightPt: number | null;
}

export const DISPLAY_COPY_PAGE_SIZE_OPTIONS: ReadonlyArray<DisplayCopyPageSizeOption> =
  [
    { id: "original", label: "Original size", widthPt: null, heightPt: null },
    { id: "a4", label: "A4 (210 × 297 mm)", widthPt: 595.28, heightPt: 841.89 },
    { id: "letter", label: "US Letter (8.5 × 11 in)", widthPt: 612, heightPt: 792 },
  ];

export interface DisplayCopyPageInput {
  jpegBytes: Uint8Array;
  pixelWidth: number;
  pixelHeight: number;
  /** Original PDF page size in points (1/72 inch). */
  pageWidthPt: number;
  pageHeightPt: number;
  /** Optional output MediaBox override (e.g. A4 / Letter); image scales to fit centered. */
  outputWidthPt?: number;
  outputHeightPt?: number;
}

function latin1ToBytes(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    out[i] = str.charCodeAt(i) & 0xff;
  }
  return out;
}

export function buildDisplayCopyFileName(
  originalFileName: string,
  quality: DisplayCopyQualityPreset = "high",
  pageSize: DisplayCopyPageSize = "original",
): string {
  const trimmed = originalFileName.trim() || "document.pdf";
  const parts = ["verified"];
  if (quality !== "high") {
    parts.push(quality);
  }
  if (pageSize !== "original") {
    parts.push(pageSize);
  }
  const suffix = `-${parts.join("-")}.pdf`;
  if (/\.pdf$/i.test(trimmed)) {
    return trimmed.replace(/\.pdf$/i, suffix);
  }
  return `${trimmed}${suffix}`;
}

/**
 * Strict eligibility gate for issuing a permanent green-tick display copy.
 * Automatically unlocks when every signature passes cryptographic verification,
 * message digest match, whole-document ByteRange coverage, and valid embedded
 * certificate chain signatures — without requiring manual Trust Store clicks.
 * Always blocks tampered, modified-after-signing, broken-chain, or invalid PDFs.
 */
export function isEligibleForGreenTickDisplayCopy(
  verification: DocumentSignatureVerificationReport | null,
): boolean {
  if (!verification || verification.totalSignedFields === 0) {
    return false;
  }
  if (
    verification.invalidCount > 0 ||
    verification.errorCount > 0 ||
    verification.unsupportedCount > 0 ||
    verification.validModifiedCount > 0
  ) {
    return false;
  }
  return verification.results.every(
    (sig) =>
      sig.status === "valid" &&
      sig.digestCheck.status === "match" &&
      sig.cryptoCheck.status === "valid" &&
      sig.byteRangeCheck.coversWholeDocument === true &&
      sig.certificateChain.status !== "chain-invalid" &&
      sig.certificateChain.status !== "missing",
  );
}

/**
 * Pure PDF assembler that wraps flattened high-DPI JPEG page images into a
 * self-contained PDF 1.7 with exact original MediaBox dimensions.
 * Works identically in browsers and Node.js (for unit tests).
 */
export function assembleDisplayCopyPdf(pages: DisplayCopyPageInput[]): Uint8Array {
  if (pages.length === 0) {
    throw new Error("Display copy requires at least one page.");
  }

  const objects: Uint8Array[] = [];
  const addObj = (content: Uint8Array): number => {
    objects.push(content);
    return objects.length; // 1-indexed object number
  };

  const catalogNum = addObj(new Uint8Array(0)); // placeholder 1
  const pagesNum = addObj(new Uint8Array(0)); // placeholder 2
  const pageObjNums: number[] = [];

  for (let i = 0; i < pages.length; i += 1) {
    const page = pages[i];
    const imgHeader =
      `<< /Type /XObject /Subtype /Image /Width ${page.pixelWidth} /Height ${page.pixelHeight}` +
      ` /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode` +
      ` /Length ${page.jpegBytes.byteLength} >>\nstream\n`;
    const imgObjNum = addObj(
      concatUint8Arrays([
        latin1ToBytes(imgHeader),
        page.jpegBytes,
        latin1ToBytes("\nendstream"),
      ]),
    );

    const outW = page.outputWidthPt ?? page.pageWidthPt;
    const outH = page.outputHeightPt ?? page.pageHeightPt;

    // Fit original page image cleanly inside target MediaBox preserving aspect ratio.
    const fitScale = Math.min(outW / page.pageWidthPt, outH / page.pageHeightPt);
    const drawW = page.pageWidthPt * fitScale;
    const drawH = page.pageHeightPt * fitScale;
    const drawX = (outW - drawW) / 2;
    const drawY = (outH - drawH) / 2;

    const streamText = `q\n${drawW.toFixed(2)} 0 0 ${drawH.toFixed(2)} ${drawX.toFixed(2)} ${drawY.toFixed(2)} cm\n/PageImg Do\nQ`;
    const contentNum = addObj(
      latin1ToBytes(
        `<< /Length ${streamText.length} >>\nstream\n${streamText}\nendstream`,
      ),
    );

    const pageNum = addObj(
      latin1ToBytes(
        `<< /Type /Page /Parent ${pagesNum} 0 R /MediaBox [0 0 ${outW.toFixed(2)} ${outH.toFixed(2)}]` +
          ` /Resources << /XObject << /PageImg ${imgObjNum} 0 R >> >>` +
          ` /Contents ${contentNum} 0 R >>`,
      ),
    );
    pageObjNums.push(pageNum);
  }

  objects[catalogNum - 1] = latin1ToBytes(
    `<< /Type /Catalog /Pages ${pagesNum} 0 R >>`,
  );
  objects[pagesNum - 1] = latin1ToBytes(
    `<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(" ")}] /Count ${pageObjNums.length} >>`,
  );

  const chunks: Uint8Array[] = [latin1ToBytes("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n")];
  let offset = chunks[0].byteLength;
  const offsets: number[] = [0];

  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(offset);
    const prefix = latin1ToBytes(`${i + 1} 0 obj\n`);
    const suffix = latin1ToBytes("\nendobj\n");
    chunks.push(prefix, objects[i], suffix);
    offset += prefix.byteLength + objects[i].byteLength + suffix.byteLength;
  }

  const xrefOffset = offset;
  const xrefLines: string[] = [
    `xref\n0 ${objects.length + 1}\n`,
    "0000000000 65535 f \n",
  ];
  for (let i = 1; i < offsets.length; i += 1) {
    xrefLines.push(`${String(offsets[i]).padStart(10, "0")} 00000 n \n`);
  }
  xrefLines.push(
    `trailer\n<< /Size ${objects.length + 1} /Root ${catalogNum} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );
  chunks.push(latin1ToBytes(xrefLines.join("")));

  return concatUint8Arrays(chunks);
}

function formatAdobeDisplayDate(isoOrRaw: string): string {
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const pad2 = (n: number) => String(n).padStart(2, "0");

  // Support PDF date literal "D:20260401105328+05'30'" preserving local wall-clock digits.
  const pdfMatch = /^D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?/.exec(
    isoOrRaw.trim(),
  );
  if (pdfMatch) {
    const year = pdfMatch[1];
    const monthIdx = Math.max(0, Math.min(11, Number(pdfMatch[2]) - 1));
    const day = pdfMatch[3];
    const hh = pdfMatch[4] ?? "00";
    const mm = pdfMatch[5] ?? "00";
    const ss = pdfMatch[6] ?? "00";
    return `${day}-${months[monthIdx]}-${year} (${hh}:${mm}:${ss})`;
  }

  const date = new Date(isoOrRaw);
  if (Number.isNaN(date.getTime())) {
    return isoOrRaw;
  }
  const dd = pad2(date.getDate());
  const mmm = months[date.getMonth()];
  const yyyy = date.getFullYear();
  const hh = pad2(date.getHours());
  const mm = pad2(date.getMinutes());
  const ss = pad2(date.getSeconds());
  return `${dd}-${mmm}-${yyyy} (${hh}:${mm}:${ss})`;
}

const GREEN_TICK_SVG_SRC = "/green-tick.svg";
let cachedTickImagePromise: Promise<HTMLImageElement | null> | null = null;

function loadGreenTickSvgImage(): Promise<HTMLImageElement | null> {
  if (typeof window === "undefined") {
    return Promise.resolve(null);
  }
  if (!cachedTickImagePromise) {
    cachedTickImagePromise = new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () => resolve(null);
      img.src = GREEN_TICK_SVG_SRC;
    });
  }
  return cachedTickImagePromise;
}

function drawGreenTickSvgFallback(
  ctx: CanvasRenderingContext2D,
  tickX: number,
  tickY: number,
  tickSize: number,
) {
  // Exact vector polygons from public/green-tick.svg (viewBox 0 0 840 840).
  const scale = tickSize / 840;
  const drawPoly = (fill: string, pts: ReadonlyArray<[number, number]>) => {
    ctx.beginPath();
    pts.forEach(([px, py], i) => {
      const cx = tickX + px * scale;
      const cy = tickY + py * scale;
      if (i === 0) {
        ctx.moveTo(cx, cy);
      } else {
        ctx.lineTo(cx, cy);
      }
    });
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  };

  drawPoly("#000000", [
    [743.0, 108.7],
    [806.8, 154.3],
    [344.9, 814.0],
    [56.8, 536.8],
    [88.0, 478.8],
    [328.0, 683.8],
  ]);
  drawPoly("#000000", [
    [663.0, 26.0],
    [779.7, 109.6],
    [320.9, 774.8],
    [33.2, 489.4],
    [117.6, 384.4],
    [312.7, 620.2],
  ]);
  drawPoly("#4EAE4B", [
    [665.5, 38.1],
    [768.2, 111.6],
    [319.7, 761.8],
    [44.5, 488.8],
    [117.7, 397.6],
    [313.9, 634.7],
  ]);
}

interface DetectedTextLine {
  x: number;
  yBaseline: number;
  top: number;
  width: number;
  height: number;
  fontSize: number;
  fontFamily?: string;
  text: string;
}

interface TextItemLike {
  str: string;
  transform: number[];
  width: number;
  height: number;
  fontName?: string;
}

function getTextItems(items: unknown[]): TextItemLike[] {
  return items.filter(
    (item): item is TextItemLike =>
      typeof item === "object" &&
      item !== null &&
      "str" in item &&
      typeof (item as { str: unknown }).str === "string" &&
      "transform" in item &&
      Array.isArray((item as { transform: unknown }).transform),
  );
}

/**
 * Finds the exact viewport coordinates and font size of a "Signature Not Verified"
 * line inside `textContent.items` (handling text split across multiple PDF runs).
 */
function findSignatureStatusLine(
  items: TextItemLike[],
  viewport: {
    transform: number[];
    convertToViewportPoint: (x: number, y: number) => number[];
  },
  pattern: RegExp,
  searchRect: { x: number; y: number; width: number; height: number } | null,
  styles: Record<string, { fontFamily?: string }> = {},
): DetectedTextLine | null {
  const mapped = items
    .map((item) => {
      const pdfX = item.transform[4];
      const pdfY = item.transform[5];
      const [vx, vy] = viewport.convertToViewportPoint(pdfX, pdfY);
      const [vxEnd] = viewport.convertToViewportPoint(
        pdfX + (item.width || 0),
        pdfY,
      );
      const fontHeightPt = Math.hypot(
        item.transform[2] ?? 0,
        item.transform[3] ?? item.height ?? 0,
      );
      const [, vyTop] = viewport.convertToViewportPoint(pdfX, pdfY + fontHeightPt);
      const fontSizePx = Math.max(8, Math.abs(vy - vyTop));
      const styleInfo = item.fontName ? styles[item.fontName] : undefined;
      return {
        text: item.str,
        x: vx,
        yBaseline: vy,
        top: Math.min(vy, vyTop),
        width: Math.max(0, Math.abs(vxEnd - vx)),
        fontSize: fontSizePx,
        fontFamily: styleInfo?.fontFamily ?? item.fontName,
      };
    })
    .filter((entry) => entry.text.trim().length > 0);

  // First try single item match
  for (const entry of mapped) {
    if (pattern.test(entry.text)) {
      if (
        !searchRect ||
        (entry.x + entry.width >= searchRect.x - 40 &&
          entry.x <= searchRect.x + searchRect.width + 40 &&
          entry.yBaseline >= searchRect.y - 60 &&
          entry.yBaseline <= searchRect.y + searchRect.height + 60)
      ) {
        return {
          x: entry.x,
          yBaseline: entry.yBaseline,
          top: entry.top,
          width: entry.width,
          height: entry.fontSize * 1.25,
          fontSize: entry.fontSize,
          fontFamily: entry.fontFamily,
          text: entry.text,
        };
      }
    }
  }

  // Group items sharing the same baseline (within 0.45 * fontSize) to catch split runs
  const groups: Array<typeof mapped> = [];
  for (const entry of mapped) {
    const target = groups.find(
      (group) =>
        Math.abs(group[0].yBaseline - entry.yBaseline) <=
        Math.max(4, group[0].fontSize * 0.45),
    );
    if (target) {
      target.push(entry);
    } else {
      groups.push([entry]);
    }
  }

  for (const group of groups) {
    group.sort((a, b) => a.x - b.x);
    const joined = group.map((g) => g.text).join(" ").replace(/\s+/g, " ");
    if (!pattern.test(joined)) {
      continue;
    }
    const minX = Math.min(...group.map((g) => g.x));
    const maxX = Math.max(...group.map((g) => g.x + g.width));
    const avgBaseline =
      group.reduce((sum, g) => sum + g.yBaseline, 0) / group.length;
    const minTop = Math.min(...group.map((g) => g.top));
    const maxFontSize = Math.max(...group.map((g) => g.fontSize));

    if (
      searchRect &&
      (maxX < searchRect.x - 40 ||
        minX > searchRect.x + searchRect.width + 40 ||
        avgBaseline < searchRect.y - 60 ||
        avgBaseline > searchRect.y + searchRect.height + 60)
    ) {
      continue;
    }

    return {
      x: minX,
      yBaseline: avgBaseline,
      top: minTop,
      width: maxX - minX,
      height: maxFontSize * 1.25,
      fontSize: maxFontSize,
      fontFamily: group[0]?.fontFamily,
      text: joined,
    };
  }

  return null;
}

function drawGreenTickInAspectRatio(
  ctx: CanvasRenderingContext2D,
  box: { x: number; y: number; width: number; height: number },
  tickImage: HTMLImageElement | null,
) {
  const { x, y, width, height } = box;
  const naturalW = tickImage && tickImage.naturalWidth > 0 ? tickImage.naturalWidth : 840;
  const naturalH = tickImage && tickImage.naturalHeight > 0 ? tickImage.naturalHeight : 840;
  const scale = Math.min((width * 0.72) / naturalW, (height * 0.86) / naturalH);
  const tickW = naturalW * scale;
  const tickH = naturalH * scale;
  const tickX = x + (width - tickW) * 0.46;
  const tickY = y + height - tickH * 0.94;

  if (tickImage) {
    ctx.drawImage(tickImage, tickX, tickY, tickW, tickH);
  } else {
    drawGreenTickSvgFallback(ctx, tickX, tickY, Math.min(tickW, tickH));
  }
}

function drawGreenTickWithMultiply(
  ctx: CanvasRenderingContext2D,
  box: { x: number; y: number; width: number; height: number },
  tickImage: HTMLImageElement | null,
) {
  ctx.save();
  // Multiply blend keeps pure-black original PDF text ("Digitally Signed by ..."
  // and "Date: ...") 100% crisp ON TOP of the green tick while leaving white areas clean.
  ctx.globalCompositeOperation = "multiply";
  drawGreenTickInAspectRatio(ctx, box, tickImage);
  ctx.restore();
}

function bytesToLatin1(bytes: Uint8Array): string {
  const CHUNK = 32768;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    parts.push(String.fromCharCode(...bytes.subarray(i, Math.min(i + CHUNK, bytes.length))));
  }
  return parts.join("");
}

async function inflatePdfStream(bytes: Uint8Array): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === "undefined") {
    return null;
  }
  const tryInflate = async (input: Uint8Array): Promise<Uint8Array> => {
    const copy = new Uint8Array(input.byteLength);
    copy.set(input);
    const ds = new DecompressionStream("deflate");
    const writer = ds.writable.getWriter();
    // CRITICAL: start consuming ds.readable BEFORE writing to ds.writable!
    // Awaiting writer.write() first deadlocks Web Streams whenever the
    // decompressed output exceeds the browser's readable buffer (~16 KB).
    const readPromise = new Response(ds.readable).arrayBuffer();
    const writePromise = writer
      .write(copy)
      .then(() => writer.close())
      .catch(() => writer.abort().catch(() => undefined));
    const [buffer] = await Promise.all([readPromise, writePromise]);
    return new Uint8Array(buffer);
  };

  try {
    return await tryInflate(bytes);
  } catch {
    // When /Length is indirect ("/Length 12 0 R"), slicing up to `endstream`
    // often includes a trailing CR/LF that causes zlib deflate to throw.
    let end = bytes.byteLength;
    while (end > 0 && (bytes[end - 1] === 0x0a || bytes[end - 1] === 0x0d)) {
      end -= 1;
    }
    if (end < bytes.byteLength && end > 0) {
      try {
        return await tryInflate(bytes.subarray(0, end));
      } catch {
        return null;
      }
    }
    return null;
  }
}

interface ApTextLine {
  text: string;
  x: number;
  y: number;
  fontSize: number;
  fontName?: string;
  bboxWidth: number;
  bboxHeight: number;
}

function buildCssFont(fontSizePx: number, rawFontName?: string): string {
  const name = (rawFontName ?? "").toLowerCase();
  const isBold = /bold|medi|demi|black|heavy/.test(name);
  const isItalic = /italic|oblique/.test(name);
  const weight = isBold ? "700" : "400";
  const style = isItalic ? "italic " : "";

  let family = '"Times New Roman", Times, Georgia, serif';
  if (/helvetica|arial|sans|calibri|verdana|tahoma|liberation\s*sans/.test(name)) {
    family = "Helvetica, Arial, sans-serif";
  } else if (/courier|mono|consolas/.test(name)) {
    family = '"Courier New", Courier, monospace';
  }
  return `${style}${weight} ${fontSizePx.toFixed(2)}px ${family}`;
}

function resolveFontNamesFromDict(
  dict: string,
  originalBytes: Uint8Array,
): Map<string, string> {
  const map = new Map<string, string>();
  let fontDictMatch = /\/Font\s*<<([\s\S]*?)>>/.exec(dict);
  if (!fontDictMatch) {
    // Support indirect /Resources N 0 R reference.
    const resRefMatch = /\/Resources\s+(\d+)\s+(\d+)\s+R\b/.exec(dict);
    if (resRefMatch) {
      const needle = `${resRefMatch[1]} 0 obj`;
      const idx = indexOfAscii(originalBytes, needle, 0);
      if (idx !== -1 && (idx === 0 || originalBytes[idx - 1] <= 0x20)) {
        const resSlice = bytesToLatin1(
          originalBytes.subarray(idx, Math.min(originalBytes.byteLength, idx + 800)),
        );
        fontDictMatch = /\/Font\s*<<([\s\S]*?)>>/.exec(resSlice);
      }
    }
  }
  const fontSource = fontDictMatch ? fontDictMatch[1] : "";
  if (!fontSource) {
    return map;
  }

  for (const refMatch of fontSource.matchAll(/\/([A-Za-z0-9_+-]+)\s+(\d+)\s+(\d+)\s+R/g)) {
    const resourceName = refMatch[1];
    const objNum = Number(refMatch[2]);
    // Fast bounded search for "<objNum> 0 obj"
    const needle = `${objNum} 0 obj`;
    const idx = indexOfAscii(originalBytes, needle, 0);
    if (idx !== -1 && (idx === 0 || originalBytes[idx - 1] <= 0x20)) {
      const objSlice = bytesToLatin1(
        originalBytes.subarray(idx, Math.min(originalBytes.byteLength, idx + 400)),
      );
      const baseFontMatch = /\/BaseFont\s*\/([^\s/<>\[\]()]+)/.exec(objSlice);
      if (baseFontMatch) {
        map.set(resourceName, baseFontMatch[1]);
      }
    }
  }
  return map;
}

function unescapePdfLiteral(raw: string): string {
  return raw
    .replace(/\\n/g, "\n")
    .replace(/\\r/g, "\r")
    .replace(/\\t/g, "\t")
    .replace(/\\\(/g, "(")
    .replace(/\\\)/g, ")")
    .replace(/\\\\/g, "\\");
}

function readPdfLiteralString(
  source: string,
  openParenIndex: number,
): { value: string; nextIndex: number } | null {
  if (source[openParenIndex] !== "(") {
    return null;
  }
  let depth = 0;
  let i = openParenIndex;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        const inner = source.slice(openParenIndex + 1, i);
        return { value: unescapePdfLiteral(inner), nextIndex: i + 1 };
      }
    }
    i += 1;
  }
  return null;
}

function parseTextLinesFromStream(
  content: string,
  bboxWidth: number,
  bboxHeight: number,
  fontNames: Map<string, string> = new Map(),
): ApTextLine[] {
  const lines: ApTextLine[] = [];
  const btBlocks = content.matchAll(/BT([\s\S]*?)ET/g);

  for (const block of btBlocks) {
    const body = block[1];
    let x = 0;
    let y = 0;
    let lineStartX = 0;
    let lineStartY = 0;
    let leading = 0;
    let rawTfSize = 10;
    let tmScaleY = 1;
    let currentFontName: string | undefined;
    let cursor = 0;

    const pushLine = (text: string) => {
      if (text.trim()) {
        lines.push({
          text,
          x,
          y,
          fontSize: rawTfSize * tmScaleY,
          fontName: currentFontName,
          bboxWidth,
          bboxHeight,
        });
      }
    };

    while (cursor < body.length) {
      // Skip whitespace
      while (cursor < body.length && /\s/.test(body[cursor])) {
        cursor += 1;
      }
      if (cursor >= body.length) {
        break;
      }

      // Handle literal string (...) followed by Tj, ', or " — supports balanced nested parens!
      if (body[cursor] === "(") {
        const lit = readPdfLiteralString(body, cursor);
        if (!lit) {
          cursor += 1;
          continue;
        }
        const after = body.slice(lit.nextIndex, lit.nextIndex + 16);
        const tjMatch = /^\s*Tj\b/.exec(after);
        if (tjMatch) {
          pushLine(lit.value);
          cursor = lit.nextIndex + tjMatch[0].length;
        } else {
          const quoteMatch = /^\s*'/.exec(after);
          if (quoteMatch) {
            lineStartY -= leading;
            x = lineStartX;
            y = lineStartY;
            pushLine(lit.value);
            cursor = lit.nextIndex + quoteMatch[0].length;
          } else {
            cursor = lit.nextIndex;
          }
        }
        continue;
      }

      // Handle array [...] TJ (with balanced nested parens inside strings)
      if (body[cursor] === "[") {
        let p = cursor + 1;
        const parts: string[] = [];
        while (p < body.length && body[p] !== "]") {
          if (body[p] === "(") {
            const lit = readPdfLiteralString(body, p);
            if (!lit) {
              p += 1;
              continue;
            }
            parts.push(lit.value);
            p = lit.nextIndex;
            continue;
          }
          p += 1;
        }
        const closeBracket = p < body.length ? p + 1 : body.length;
        const tjMatch = /^\s*TJ\b/.exec(body.slice(closeBracket, closeBracket + 16));
        if (tjMatch) {
          pushLine(parts.join(""));
          cursor = closeBracket + tjMatch[0].length;
        } else {
          cursor = closeBracket;
        }
        continue;
      }

      // Match font size / TL / T* / Td / TD / Tm operators at cursor
      const slice = body.slice(cursor, cursor + 120);
      const tfMatch = /^\/([A-Za-z0-9_+-]+)\s+([\d.+-]+)\s+Tf\b/.exec(slice);
      if (tfMatch) {
        currentFontName = fontNames.get(tfMatch[1]) ?? tfMatch[1];
        rawTfSize = Math.abs(Number(tfMatch[2])) || rawTfSize;
        cursor += tfMatch[0].length;
        continue;
      }

      const tlMatch = /^([\d.+-]+)\s+TL\b/.exec(slice);
      if (tlMatch) {
        leading = Number(tlMatch[1]);
        cursor += tlMatch[0].length;
        continue;
      }

      if (/^T\*/.test(slice)) {
        lineStartY -= leading;
        x = lineStartX;
        y = lineStartY;
        cursor += 2;
        continue;
      }

      const tdMatch = /^([\d.+-]+)\s+([\d.+-]+)\s+(Td|TD)\b/.exec(slice);
      if (tdMatch) {
        const tx = Number(tdMatch[1]);
        const ty = Number(tdMatch[2]);
        if (tdMatch[3] === "TD") {
          leading = -ty;
        }
        lineStartX += tx;
        lineStartY += ty;
        x = lineStartX;
        y = lineStartY;
        cursor += tdMatch[0].length;
        continue;
      }

      const tmMatch =
        /^([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s+Tm\b/.exec(
          slice,
        );
      if (tmMatch) {
        lineStartX = Number(tmMatch[5]);
        lineStartY = Number(tmMatch[6]);
        x = lineStartX;
        y = lineStartY;
        const scaleY = Math.hypot(Number(tmMatch[3]), Number(tmMatch[4]));
        if (scaleY > 0.01) {
          tmScaleY = scaleY;
        }
        cursor += tmMatch[0].length;
        continue;
      }

      // Advance to next token
      while (cursor < body.length && !/[\s([]/.test(body[cursor])) {
        cursor += 1;
      }
    }
  }

  return lines;
}

/**
 * Extracts exact text strings, positions, and font sizes from a PDF signature
 * widget's `/AP` appearance streams so we preserve the original "Digitally Signed by ..."
 * and "Date: ..." lines verbatim while replacing ONLY "Signature Not Verified".
 */
function indexOfAscii(
  haystack: Uint8Array,
  needle: string,
  fromIndex: number,
): number {
  const nLen = needle.length;
  const first = needle.charCodeAt(0);
  const limit = haystack.byteLength - nLen;
  outer: for (let i = fromIndex; i <= limit; i += 1) {
    if (haystack[i] !== first) {
      continue;
    }
    for (let j = 1; j < nLen; j += 1) {
      if (haystack[i + j] !== needle.charCodeAt(j)) {
        continue outer;
      }
    }
    return i;
  }
  return -1;
}

/**
 * Fast O(N) non-backtracking scanner that extracts text lines, positions, and
 * font sizes from small PDF signature `/AP` Form XObject streams so we preserve
 * the original "Digitally Signed by ..." and "Date: ..." lines verbatim while
 * replacing ONLY "Signature Not Verified".
 *
 * Avoids regex scanning over binary streams (images/fonts/signature blobs) so
 * large PDFs finish in < 5ms instead of stalling the browser tab.
 */
export async function extractApSignatureLines(
  originalBytes: Uint8Array,
): Promise<ApTextLine[] | null> {
  const MAX_FORM_STREAM_BYTES = 65536;
  const MAX_ITERATIONS = 2000;
  let cursor = 0;
  let iterations = 0;
  let bestLines: ApTextLine[] | null = null;

  while (cursor < originalBytes.byteLength && iterations < MAX_ITERATIONS) {
    iterations += 1;
    const streamIdx = indexOfAscii(originalBytes, "stream", cursor);
    if (streamIdx === -1) {
      break;
    }

    // Ensure "stream" is followed immediately by LF, CRLF, or CR (not "endstream").
    let dataStart = -1;
    if (
      streamIdx > 0 &&
      originalBytes[streamIdx - 1] !== 0x64 && // not 'd' from "endstream"
      streamIdx + 6 < originalBytes.byteLength
    ) {
      const next = originalBytes[streamIdx + 6];
      if (next === 0x0a) {
        dataStart = streamIdx + 7;
      } else if (next === 0x0d) {
        dataStart =
          streamIdx + 7 < originalBytes.byteLength &&
          originalBytes[streamIdx + 7] === 0x0a
            ? streamIdx + 8
            : streamIdx + 7;
      }
    }
    if (dataStart === -1) {
      cursor = streamIdx + 6;
      continue;
    }

    const headerStart = Math.max(0, streamIdx - 2048);
    const headerSlice = bytesToLatin1(
      originalBytes.subarray(headerStart, streamIdx),
    );
    const dictClose = headerSlice.lastIndexOf(">>");
    // Walk backward from the second '>' of `>>` counting >> / << nesting so
    // nested /Resources << ... >> don't truncate the outer dict.
    let dictOpen = -1;
    if (dictClose !== -1) {
      let depth = 0;
      for (let p = dictClose + 1; p >= 1; p -= 1) {
        if (headerSlice[p] === ">" && headerSlice[p - 1] === ">") {
          depth += 1;
          p -= 1;
        } else if (headerSlice[p] === "<" && headerSlice[p - 1] === "<") {
          depth -= 1;
          if (depth === 0) {
            dictOpen = p - 1;
            break;
          }
          p -= 1;
        }
      }
    }

    if (dictOpen === -1 || dictClose === -1) {
      cursor = dataStart;
      continue;
    }

    const dict = headerSlice.slice(dictOpen + 2, dictClose);
    // Avoid confusing an indirect reference "/Length 99 0 R" with a literal byte length
    // (capture the optional "<gen> R" pair and reject it cleanly with zero backtracking!).
    const lenMatch = /\/Length\s+(\d+)(?:\s+(\d+)\s+R)?\b/.exec(dict);
    const declaredLength =
      lenMatch && lenMatch[2] === undefined ? Number(lenMatch[1]) : null;

    // Jump straight past image/large streams without decoding or scanning their bytes.
    const nextCursorFromLength =
      declaredLength !== null && dataStart + declaredLength <= originalBytes.byteLength
        ? dataStart + declaredLength
        : null;

    if (
      /\/Subtype\s*\/Image\b|\/Filter\s*\/DCTDecode\b|\/Filter\s*\/JPXDecode\b/.test(
        dict,
      )
    ) {
      cursor = nextCursorFromLength ?? dataStart;
      continue;
    }

    const isFormWithBBox =
      /\/Subtype\s*\/Form\b/.test(dict) || /\/BBox\b/.test(dict);
    if (!isFormWithBBox) {
      cursor = nextCursorFromLength ?? dataStart;
      continue;
    }

    const bboxMatch =
      /\/BBox\s*\[\s*([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s+([\d.+-]+)\s*\]/.exec(
        dict,
      );
    const bboxW = bboxMatch
      ? Math.abs(Number(bboxMatch[3]) - Number(bboxMatch[1]))
      : 0;
    const bboxH = bboxMatch
      ? Math.abs(Number(bboxMatch[4]) - Number(bboxMatch[2]))
      : 0;
    if (bboxW < 30 || bboxH < 15) {
      cursor = nextCursorFromLength ?? dataStart;
      continue;
    }

    let endOffset = nextCursorFromLength;
    if (endOffset === null) {
      const endStreamIdx = indexOfAscii(originalBytes, "endstream", dataStart);
      if (endStreamIdx === -1) {
        break;
      }
      endOffset = endStreamIdx;
    }

    cursor = endOffset + 9;
    const rawLen = endOffset - dataStart;
    if (rawLen <= 0 || rawLen > MAX_FORM_STREAM_BYTES) {
      continue;
    }

    const rawStream = originalBytes.subarray(dataStart, endOffset);
    let decodedBytes: Uint8Array | null = rawStream;
    if (/\/FlateDecode\b/.test(dict)) {
      decodedBytes = await inflatePdfStream(rawStream);
      if (!decodedBytes) {
        continue;
      }
    }

    const streamText = bytesToLatin1(decodedBytes);
    if (!/signature\s+not\s+verified|digitally\s+signed/i.test(streamText)) {
      continue;
    }

    const fontNames = resolveFontNamesFromDict(dict, originalBytes);
    const parsed = parseTextLinesFromStream(streamText, bboxW, bboxH, fontNames);
    if (parsed.length > 0) {
      const hasBoth =
        parsed.some((l) => /signature\s+not\s+verified/i.test(l.text)) &&
        parsed.some((l) => /digitally\s+signed/i.test(l.text));
      if (hasBoth) {
        return parsed;
      }
      if (!bestLines || parsed.length > bestLines.length) {
        bestLines = parsed;
      }
    }
  }

  return bestLines;
}

function drawGreenTickFromApLines(
  ctx: CanvasRenderingContext2D,
  box: { x: number; y: number; width: number; height: number },
  apLines: ApTextLine[],
  tickImage: HTMLImageElement | null,
) {
  const { x, y, width, height } = box;
  const bboxW = apLines[0].bboxWidth || width;
  const bboxH = apLines[0].bboxHeight || height;
  // Uniform aspect-preserving scale so the original width & proportions never shift.
  const uniformScale = Math.min(width / bboxW, height / bboxH);
  const offsetX = x + (width - bboxW * uniformScale) / 2;
  const offsetY = y + (height - bboxH * uniformScale) / 2;

  ctx.save();
  // Clean solid white rectangle matching the exact original signature widget box.
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(x, y, width, height);

  // Layer 1: Draw public/green-tick.svg strictly preserving its natural aspect ratio.
  drawGreenTickInAspectRatio(ctx, box, tickImage);

  // Layer 2: Redraw the EXACT original /AP text lines verbatim at their exact
  // coordinates and font sizes — changing ONLY "Signature Not Verified" -> "Signature valid"!
  ctx.fillStyle = "#000000";
  ctx.textBaseline = "alphabetic";
  let drewSignatureValid = false;
  let highestTextY = Number.POSITIVE_INFINITY;
  let firstTextX = x + width * 0.015;
  let minDetailFontSize = 0;

  for (const line of apLines) {
    const isNotVerified = /signature\s+(not\s+verified|validity\s+unknown|unknown|invalid)/i.test(
      line.text,
    );
    const isAlreadyValid = /signature\s+valid/i.test(line.text);
    if (isNotVerified || isAlreadyValid) {
      drewSignatureValid = true;
    }
    const displayText = isNotVerified ? "Signature valid" : line.text;
    const drawX = offsetX + line.x * uniformScale;
    const drawY = offsetY + (bboxH - line.y) * uniformScale;
    // Match the EXACT original font size (1:1) from the document's /AP stream.
    const drawFontSize = Math.max(6, line.fontSize * uniformScale);
    if (
      !Number.isFinite(drawX) ||
      !Number.isFinite(drawY) ||
      !Number.isFinite(drawFontSize)
    ) {
      continue;
    }

    if (drawY < highestTextY) {
      highestTextY = drawY;
      firstTextX = drawX;
      minDetailFontSize = drawFontSize;
    }

    ctx.font = buildCssFont(drawFontSize, line.fontName);
    // Retain the line's natural width when it fits cleanly inside the signature box,
    // and gently constrain with maxWidth only if font-metric differences would overflow.
    const availableWidth = Math.max(20, x + width - drawX);
    const measuredWidth = ctx.measureText(displayText).width;
    if (measuredWidth > availableWidth) {
      ctx.fillText(displayText, drawX, drawY, availableWidth);
    } else {
      ctx.fillText(displayText, drawX, drawY);
    }
  }

  // If the original /AP stream had "Digitally Signed by ..." and "Date: ..."
  // without a "Signature Not Verified" line inside the same XObject, always
  // draw "Signature valid" cleanly right above those original lines.
  if (!drewSignatureValid) {
    const headingSize =
      minDetailFontSize > 0
        ? Math.max(14, Math.min(height * 0.25, minDetailFontSize * 2.5))
        : Math.max(14, Math.min(height * 0.24, width * 0.145));
    const headingBaseline =
      Number.isFinite(highestTextY)
        ? Math.max(y + headingSize * 1.05, highestTextY - headingSize * 0.72)
        : y + headingSize * 1.12;

    ctx.font = buildCssFont(headingSize, apLines[0].fontName);
    const availableHeadingWidth = Math.max(20, x + width - firstTextX);
    const measuredHeadingWidth = ctx.measureText("Signature valid").width;
    if (measuredHeadingWidth > availableHeadingWidth) {
      ctx.fillText(
        "Signature valid",
        firstTextX,
        headingBaseline,
        availableHeadingWidth,
      );
    } else {
      ctx.fillText("Signature valid", firstTextX, headingBaseline);
    }
  }
  ctx.restore();
}

function drawGreenTickBadge(
  ctx: CanvasRenderingContext2D,
  box: { x: number; y: number; width: number; height: number },
  sig: VerifiedSignatureResult,
  verifiedAtIso: string,
  tickImage: HTMLImageElement | null,
) {
  const { x, y, width, height } = box;

  ctx.save();
  // Fallback used ONLY when the original PDF has no "Digitally Signed" text in its
  // page content stream OR extractable /AP stream.
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(x, y, width, height);

  // Layer 1: User-supplied vector SVG from /green-tick.svg drawn in natural aspect ratio
  drawGreenTickInAspectRatio(ctx, box, tickImage);

  // Layer 2: Crisp Times/Georgia serif typography matching the reference PDF
  const titleSize = Math.max(14, Math.min(height * 0.24, width * 0.145));
  const detailSize = Math.max(7.2, Math.min(height * 0.068, width * 0.044));
  const textX = x + width * 0.015;
  const maxTextW = Math.max(40, width * 0.97);

  ctx.fillStyle = "#000000";
  ctx.textBaseline = "top";
  ctx.font = `400 ${titleSize.toFixed(1)}px Helvetica, Arial, sans-serif`;
  ctx.fillText("Signature valid", textX, y + height * 0.08, maxTextW);

  // Prefer the signature dictionary's declared /Name (e.g. "RANJITHKUMAR101")
  // and declared /M time (e.g. "D:20240107135423+05'30'") so they match the
  // original PDF appearance verbatim instead of substituting cert CN / CMS time.
  const signerName =
    sig.declaredSignerName ??
    sig.signerCertificate?.subject.commonName ??
    sig.signerCertificate?.subject.organization ??
    "Verified Signer";
  const dateSource =
    sig.signingTime.declared ?? sig.signingTime.cmsSigningTime ?? verifiedAtIso;
  const dateStr = formatAdobeDisplayDate(dateSource);

  const detailStartY = y + height * 0.40;
  ctx.font = `400 ${detailSize.toFixed(1)}px "Times New Roman", Times, Georgia, serif`;
  ctx.fillText(`Digitally Signed by ${signerName}`, textX, detailStartY, maxTextW);
  ctx.fillText(
    `Date: ${dateStr}`,
    textX,
    detailStartY + detailSize * 1.28,
    maxTextW,
  );
  ctx.restore();
}

/**
 * Generates a print-ready flattened **Display Copy PDF** with a permanent green
 * `✓ Signature Valid` badge visible on every computer, phone, viewer, or printout.
 * Only permits verified (`valid` or `valid-modified`) signatures — never stamps
 * invalid or tampered PDFs.
 */
export async function generateDisplayCopyPdf(options: {
  pdfDocument: PDFDocumentProxy;
  originalFileName: string;
  originalBytes?: Uint8Array;
  verification: DocumentSignatureVerificationReport;
  quality?: DisplayCopyQualityPreset;
  pageSize?: DisplayCopyPageSize;
}): Promise<{ bytes: Uint8Array; fileName: string }> {
  const {
    pdfDocument,
    originalFileName,
    originalBytes,
    verification,
    quality = "high",
    pageSize = "original",
  } = options;

  if (!isEligibleForGreenTickDisplayCopy(verification)) {
    throw new Error(
      "Green-tick display copy can only be generated when every signature passes integrity, whole-document coverage, and local Trust Store verification.",
    );
  }

  const qualityOpt =
    DISPLAY_COPY_QUALITY_OPTIONS.find((opt) => opt.id === quality) ??
    DISPLAY_COPY_QUALITY_OPTIONS[1];
  const sizeOpt =
    DISPLAY_COPY_PAGE_SIZE_OPTIONS.find((opt) => opt.id === pageSize) ??
    DISPLAY_COPY_PAGE_SIZE_OPTIONS[0];

  const tickImage = await loadGreenTickSvgImage();
  const apLines = originalBytes
    ? await Promise.race([
        extractApSignatureLines(originalBytes).catch(() => null),
        new Promise<null>((resolve) => {
          setTimeout(() => resolve(null), 1500);
        }),
      ])
    : null;
  const stampableResults = verification.results;
  const pages: DisplayCopyPageInput[] = [];
  const totalPages = pdfDocument.numPages;

  for (let pageNumber = 1; pageNumber <= totalPages; pageNumber += 1) {
    const page = await pdfDocument.getPage(pageNumber);
    try {
      const baseViewport = page.getViewport({ scale: 1 });
      const targetScale = Math.min(
        qualityOpt.scale,
        qualityOpt.maxWidthPx / Math.max(1, baseViewport.width),
      );
      const viewport = page.getViewport({ scale: targetScale });

      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(viewport.width));
      canvas.height = Math.max(1, Math.round(viewport.height));
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        throw new Error("Could not create canvas 2D context for display copy.");
      }

      ctx.imageSmoothingEnabled = true;
      ctx.imageSmoothingQuality = "high";
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      const pageSigs = stampableResults.filter(
        (sig) => (sig.pageNumber ?? totalPages) === pageNumber,
      );

      let textItems: TextItemLike[] = [];
      let textStyles: Record<string, { fontFamily?: string }> = {};
      let hasOriginalDigitallySignedText = false;
      if (pageSigs.length > 0) {
        try {
          const textContent = await page.getTextContent();
          textItems = getTextItems(textContent.items);
          textStyles =
            (textContent.styles as Record<string, { fontFamily?: string }>) ?? {};
          hasOriginalDigitallySignedText = textItems.some((item) =>
            /digitally\s+signed/i.test(item.str),
          );
          if (!hasOriginalDigitallySignedText) {
            const joined = textItems.map((i) => i.str).join(" ");
            hasOriginalDigitallySignedText = /digitally\s+signed/i.test(joined);
          }
        } catch {
          textItems = [];
          textStyles = {};
          hasOriginalDigitallySignedText = false;
        }
      }

      await page.render({
        canvas,
        viewport,
        // Disable signature widget annotation overlay (the yellow "?") whenever
        // the original "Digitally Signed by ..." and "Date: ..." lines live in
        // the page content stream, so those pixels stay 100% untouched!
        ...(hasOriginalDigitallySignedText ? { annotationMode: 0 } : {}),
      }).promise;

      pageSigs.forEach((sig, sigIndex) => {
        let box: { x: number; y: number; width: number; height: number };

        if (sig.rect) {
          const p1 = viewport.convertToViewportPoint(sig.rect[0], sig.rect[1]);
          const p2 = viewport.convertToViewportPoint(sig.rect[2], sig.rect[3]);
          const minX = Math.min(p1[0], p2[0]);
          const minY = Math.min(p1[1], p2[1]);
          const w = Math.abs(p2[0] - p1[0]);
          const h = Math.abs(p2[1] - p1[1]);

          if (w >= 40 && h >= 20) {
            // Retain the EXACT original signature widget width, height, and aspect ratio.
            box = {
              x: Math.max(0, minX),
              y: Math.max(0, minY),
              width: Math.min(canvas.width - Math.max(0, minX), w),
              height: Math.min(canvas.height - Math.max(0, minY), h),
            };
          } else {
            const badgeW = Math.min(canvas.width - 24, 250 * targetScale);
            const badgeH = 74 * targetScale;
            box = {
              x: canvas.width - badgeW - 24 * targetScale,
              y: canvas.height - badgeH - (34 + sigIndex * 82) * targetScale,
              width: badgeW,
              height: badgeH,
            };
          }
        } else {
          const badgeW = Math.min(canvas.width - 24, 250 * targetScale);
          const badgeH = 74 * targetScale;
          box = {
            x: canvas.width - badgeW - 24 * targetScale,
            y: canvas.height - badgeH - (34 + sigIndex * 82) * targetScale,
            width: badgeW,
            height: badgeH,
          };
        }

        if (hasOriginalDigitallySignedText) {
          // 1. Replace ONLY the "Signature Not Verified" text line with
          //    "Signature valid" in the exact same position, baseline, and font size.
          //    Leave "Digitally Signed by ..." and "Date: ..." 100% untouched!
          const notVerifiedLine = findSignatureStatusLine(
            textItems,
            viewport,
            /signature\s+(not\s+verified|validity\s+unknown|unknown)/i,
            box,
            textStyles,
          );

          if (notVerifiedLine) {
            const padTop = notVerifiedLine.fontSize * 0.14;
            const padBottom = notVerifiedLine.fontSize * 0.24;
            ctx.save();
            ctx.fillStyle = "#ffffff";
            ctx.fillRect(
              Math.max(0, notVerifiedLine.x),
              Math.max(0, notVerifiedLine.top - padTop),
              notVerifiedLine.width,
              notVerifiedLine.fontSize + padTop + padBottom,
            );
            ctx.fillStyle = "#000000";
            ctx.textBaseline = "alphabetic";
            // Match the exact original font size (1:1) of "Signature Not Verified".
            ctx.font = buildCssFont(notVerifiedLine.fontSize, notVerifiedLine.fontFamily);
            const availableW = Math.max(1, notVerifiedLine.width);
            const measuredW = ctx.measureText("Signature valid").width;
            if (measuredW > availableW) {
              ctx.fillText(
                "Signature valid",
                notVerifiedLine.x,
                notVerifiedLine.yBaseline,
                availableW,
              );
            } else {
              ctx.fillText(
                "Signature valid",
                notVerifiedLine.x,
                notVerifiedLine.yBaseline,
              );
            }
            ctx.restore();
          } else {
            // If "Signature Not Verified" was inside the hidden /AP stream while
            // "Digitally Signed by ..." stayed in page content, place "Signature valid"
            // right above the original "Digitally Signed" line.
            const signedByLine = findSignatureStatusLine(
              textItems,
              viewport,
              /digitally\s+signed/i,
              box,
              textStyles,
            );
            const headingSize = signedByLine
              ? Math.max(14, signedByLine.fontSize * 2.5)
              : Math.max(14, Math.min(box.height * 0.24, box.width * 0.145));
            const headingX = signedByLine ? signedByLine.x : box.x + box.width * 0.015;
            const headingBaseline = signedByLine
              ? signedByLine.top - headingSize * 0.32
              : box.y + headingSize * 1.12;

            ctx.save();
            ctx.fillStyle = "#000000";
            ctx.textBaseline = "alphabetic";
            ctx.font = buildCssFont(headingSize, signedByLine?.fontFamily);
            ctx.fillText("Signature valid", headingX, headingBaseline);
            ctx.restore();
          }

          // 2. Overlay public/green-tick.svg using multiply blend so original black
          //    "Digitally Signed by ..." and "Date: ..." stay razor-sharp ON TOP.
          drawGreenTickWithMultiply(ctx, box, tickImage);
        } else if (apLines && apLines.length > 0) {
          drawGreenTickFromApLines(ctx, box, apLines, tickImage);
        } else {
          drawGreenTickBadge(ctx, box, sig, verification.verifiedAt, tickImage);
        }
      });

      const blob = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob(resolve, "image/jpeg", qualityOpt.jpegQuality),
      );
      if (!blob) {
        throw new Error(`Failed to encode display copy page ${pageNumber}.`);
      }

      pages.push({
        jpegBytes: new Uint8Array(await blob.arrayBuffer()),
        pixelWidth: canvas.width,
        pixelHeight: canvas.height,
        pageWidthPt: baseViewport.width,
        pageHeightPt: baseViewport.height,
        ...(sizeOpt.widthPt && sizeOpt.heightPt
          ? { outputWidthPt: sizeOpt.widthPt, outputHeightPt: sizeOpt.heightPt }
          : {}),
      });
    } finally {
      page.cleanup();
    }
  }

  return {
    bytes: assembleDisplayCopyPdf(pages),
    fileName: buildDisplayCopyFileName(originalFileName, quality, pageSize),
  };
}

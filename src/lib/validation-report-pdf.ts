import { bytesToColonHex } from "@/lib/crypto/asn1";
import { sha256Digest } from "@/lib/crypto/x509";
import { formatFileSize } from "@/lib/format";
import type { PdfInspectionResult } from "@/types/pdf";
import type {
  DocumentSignatureVerificationReport,
  VerifiedSignatureResult,
} from "@/types/signature";

export interface ValidationReportInput {
  fileName: string;
  fileSize: number;
  pdfBytes: Uint8Array;
  inspection: PdfInspectionResult;
  verification: DocumentSignatureVerificationReport;
}

function sanitizePdfText(value: string): string {
  return value
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/\u2022/g, "-")
    .replace(/\u2713/g, "OK")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

function wrapText(text: string, maxChars: number): string[] {
  const clean = text.trim();
  if (!clean) {
    return ["-"];
  }
  const lines: string[] = [];
  let remaining = clean;
  while (remaining.length > maxChars) {
    let breakAt = remaining.lastIndexOf(" ", maxChars);
    if (breakAt < Math.floor(maxChars * 0.45)) {
      breakAt = remaining.lastIndexOf(":", maxChars);
      if (breakAt !== -1) {
        breakAt += 1;
      }
    }
    if (breakAt < Math.floor(maxChars * 0.45)) {
      breakAt = maxChars;
    }
    lines.push(remaining.slice(0, breakAt).trim());
    remaining = remaining.slice(breakAt).trim();
  }
  if (remaining) {
    lines.push(remaining);
  }
  return lines;
}

function statusHeading(verification: DocumentSignatureVerificationReport): {
  title: string;
  subtitle: string;
  fillRgb: string;
  borderRgb: string;
  textRgb: string;
  isGreenCheck: boolean;
} {
  if (verification.invalidCount > 0) {
    return {
      title: "INVALID SIGNATURE DETECTED",
      subtitle:
        "One or more signatures failed cryptographic or digest verification.",
      fillRgb: "0.996 0.949 0.949",
      borderRgb: "0.863 0.149 0.149",
      textRgb: "0.600 0.106 0.106",
      isGreenCheck: false,
    };
  }

  const allValid =
    verification.totalSignedFields > 0 &&
    verification.errorCount === 0 &&
    verification.unsupportedCount === 0 &&
    verification.validModifiedCount === 0;
  const allTrusted =
    allValid &&
    verification.results.every(
      (item) => item.certificateChain.status === "trusted-local",
    );

  if (allTrusted) {
    return {
      title: "SIGNATURE VALID AND TRUSTED (LOCAL STORE)",
      subtitle:
        "Cryptographic integrity verified and certificate chain matched a trusted local anchor.",
      fillRgb: "0.925 0.992 0.961",
      borderRgb: "0.020 0.588 0.412",
      textRgb: "0.024 0.373 0.275",
      isGreenCheck: true,
    };
  }

  if (allValid) {
    return {
      title: "CRYPTOGRAPHIC INTEGRITY VALID",
      subtitle:
        "Document hash and CMS/PKCS#7 signature match. External CA trust was not configured locally.",
      fillRgb: "0.925 0.992 0.961",
      borderRgb: "0.063 0.725 0.506",
      textRgb: "0.024 0.373 0.275",
      isGreenCheck: true,
    };
  }

  return {
    title: "SIGNATURE REQUIRES REVIEW",
    subtitle:
      "At least one signature was modified after signing, unsupported, or incomplete.",
    fillRgb: "1.000 0.984 0.922",
    borderRgb: "0.851 0.467 0.024",
    textRgb: "0.573 0.251 0.055",
    isGreenCheck: false,
  };
}

function buildReportPdfBytes(
  input: ValidationReportInput,
  documentSha256: string,
): Uint8Array {
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN = 44;
  const CONTENT_W = PAGE_W - MARGIN * 2;
  const BOTTOM_LIMIT = 56;

  const pages: string[][] = [];
  let cmds: string[] = [];
  let y = PAGE_H - MARGIN;

  const pushPage = () => {
    pages.push(cmds);
    cmds = [];
    y = PAGE_H - MARGIN;
  };

  const ensureSpace = (needed: number) => {
    if (y - needed < BOTTOM_LIMIT) {
      pushPage();
    }
  };

  const drawText = (
    text: string,
    x: number,
    ty: number,
    size: number,
    font: "F1" | "F2" = "F1",
    rgb = "0.059 0.090 0.165",
  ) => {
    cmds.push(
      `${rgb} rg`,
      "BT",
      `/${font} ${size} Tf`,
      `${x.toFixed(2)} ${ty.toFixed(2)} Td`,
      `(${sanitizePdfText(text)}) Tj`,
      "ET",
    );
  };

  const drawKeyValue = (label: string, value: string, maxChars = 66) => {
    const wrapped = wrapText(value, maxChars);
    ensureSpace(wrapped.length * 13 + 6);
    drawText(label, MARGIN + 12, y, 8.5, "F2", "0.392 0.455 0.545");
    wrapped.forEach((line, idx) => {
      drawText(line, MARGIN + 138, y - idx * 12, 8.5, "F1", "0.059 0.090 0.165");
    });
    y -= wrapped.length * 12 + 4;
  };

  // Top header bar
  cmds.push("0.145 0.388 0.922 rg", `0 ${PAGE_H - 10} ${PAGE_W} 10 re f`);
  y -= 18;
  drawText(
    "PDFVerify - Digital Signature Validation Report",
    MARGIN,
    y,
    17,
    "F2",
    "0.059 0.090 0.165",
  );
  y -= 15;
  drawText(
    `Generated locally in browser on ${input.verification.verifiedAt.replace("T", " ").slice(0, 19)} UTC`,
    MARGIN,
    y,
    9,
    "F1",
    "0.392 0.455 0.545",
  );
  y -= 20;

  // Overall status banner
  const banner = statusHeading(input.verification);
  const bannerH = 54;
  cmds.push(
    `${banner.fillRgb} rg`,
    `${banner.borderRgb} RG`,
    "1.5 w",
    `${MARGIN} ${y - bannerH} ${CONTENT_W} ${bannerH} re B`,
  );

  if (banner.isGreenCheck) {
    // Draw crisp vector checkmark inside a green circle
    const cx = MARGIN + 26;
    const cy = y - bannerH / 2;
    cmds.push(
      `${banner.borderRgb} rg`,
      `${cx - 11} ${cy - 11} 22 22 re f`,
      "1 1 1 RG",
      "2.2 w",
      `${cx - 5.5} ${cy - 0.5} m ${cx - 1.5} ${cy - 5} l ${cx + 6.5} ${cy + 5.5} l S`,
    );
  } else {
    const cx = MARGIN + 26;
    const cy = y - bannerH / 2;
    cmds.push(
      `${banner.borderRgb} rg`,
      `${cx - 11} ${cy - 11} 22 22 re f`,
    );
    drawText("!", cx - 2.5, cy - 5, 14, "F2", "1 1 1");
  }

  drawText(banner.title, MARGIN + 48, y - 22, 11.5, "F2", banner.textRgb);
  drawText(banner.subtitle, MARGIN + 48, y - 38, 8.5, "F1", banner.textRgb);
  y -= bannerH + 22;

  // Document Summary section
  drawText("Document Summary", MARGIN, y, 11.5, "F2", "0.059 0.090 0.165");
  y -= 6;
  cmds.push(
    "0.886 0.910 0.941 RG",
    "0.75 w",
    `${MARGIN} ${y} m ${MARGIN + CONTENT_W} ${y} l S`,
  );
  y -= 16;

  drawKeyValue("File Name", input.fileName);
  drawKeyValue(
    "File Size / Pages",
    `${formatFileSize(input.fileSize)} | ${input.inspection.pageCount} page(s)${input.inspection.pdfVersion ? ` | PDF ${input.inspection.pdfVersion}` : ""}`,
  );
  drawKeyValue(
    "Signature Fields",
    `${input.inspection.signatures.detectedFieldCount} detected | ${input.verification.totalSignedFields} signed`,
  );
  drawKeyValue("Document SHA-256", documentSha256, 56);
  y -= 10;

  // Per-signature details
  const drawSignatureBlock = (sig: VerifiedSignatureResult, index: number) => {
    ensureSpace(170);
    drawText(
      `Signature #${index + 1}: ${sig.fieldName}`,
      MARGIN,
      y,
      11.5,
      "F2",
      "0.059 0.090 0.165",
    );
    y -= 6;
    cmds.push(
      "0.886 0.910 0.941 RG",
      "0.75 w",
      `${MARGIN} ${y} m ${MARGIN + CONTENT_W} ${y} l S`,
    );
    y -= 16;

    const statusLabel =
      sig.status === "valid" && sig.certificateChain.status === "trusted-local"
        ? "VALID & TRUSTED (Local Trust Store)"
        : sig.status === "valid"
          ? "INTEGRITY VALID (External trust unverified)"
          : sig.status === "valid-modified"
            ? "VALID - MODIFIED AFTER SIGNING"
            : sig.status.toUpperCase();

    drawKeyValue("Overall Status", statusLabel);
    drawKeyValue(
      "Digest Integrity",
      `${sig.digestCheck.status.toUpperCase()} - ${sig.digestCheck.detail}`,
      60,
    );
    drawKeyValue(
      "CMS Signature",
      `${sig.cryptoCheck.status.toUpperCase()} - ${sig.cryptoCheck.detail}`,
      60,
    );
    drawKeyValue(
      "ByteRange Coverage",
      sig.byteRangeCheck.coversWholeDocument === true
        ? `Whole file (${formatFileSize(sig.byteRangeCheck.signedBytesLength)} signed)`
        : sig.byteRangeCheck.modificationsAfterSignature
          ? `Modified after signing (${sig.byteRangeCheck.modificationsAfterSignature} incremental update(s))`
          : sig.byteRangeCheck.valid
            ? "Partial coverage"
            : "Invalid ByteRange",
    );
    drawKeyValue(
      "Algorithms / SubFilter",
      `${sig.subFilter ?? "Unknown"} | ${sig.digestAlgorithm ?? "-"} | ${sig.signatureAlgorithm ?? "-"}`,
    );

    if (sig.signerCertificate) {
      drawKeyValue(
        "Signer Subject",
        sig.signerCertificate.subject.formatted || "Unknown",
      );
      drawKeyValue(
        "Issuer",
        sig.signerCertificate.issuer.formatted || "Unknown",
      );
      drawKeyValue("Serial Number", sig.signerCertificate.serialNumberHex);
      drawKeyValue(
        "Cert Validity",
        `${sig.signerCertificate.notBefore ?? "?"} to ${sig.signerCertificate.notAfter ?? "?"} (${sig.signerCertificate.validityStatus})`,
        62,
      );
      drawKeyValue(
        "Cert SHA-256",
        sig.signerCertificate.sha256Fingerprint,
        56,
      );
      drawKeyValue(
        "Trust Chain",
        `${sig.certificateChain.status} - ${sig.certificateChain.detail}`,
        60,
      );
    }

    if (sig.signingTime.cmsSigningTime || sig.signingTime.declared) {
      drawKeyValue(
        "Signing Time",
        sig.signingTime.cmsSigningTime ?? sig.signingTime.declared ?? "-",
      );
    }
    y -= 10;
  };

  input.verification.results.forEach((sig, index) => {
    drawSignatureBlock(sig, index);
  });

  // Footer disclaimer on final page
  ensureSpace(50);
  y -= 6;
  cmds.push(
    "0.886 0.910 0.941 RG",
    "0.75 w",
    `${MARGIN} ${y} m ${MARGIN + CONTENT_W} ${y} l S`,
  );
  y -= 14;
  drawText(
    "Verification Note: Generated 100% locally in your browser using PDFVerify and the Web Crypto API.",
    MARGIN,
    y,
    8,
    "F1",
    "0.392 0.455 0.545",
  );
  y -= 11;
  drawText(
    "The original signed PDF bytes were never modified or uploaded. OCSP/CRL revocation status is not checked offline.",
    MARGIN,
    y,
    8,
    "F1",
    "0.392 0.455 0.545",
  );
  pushPage();

  // Assemble PDF 1.7 objects
  const objects: string[] = [];
  const addObj = (body: string) => {
    objects.push(body);
    return objects.length; // 1-indexed object number
  };

  const catalogObjNum = addObj(""); // placeholder 1
  const pagesObjNum = addObj(""); // placeholder 2
  const fontRegularNum = addObj(
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  );
  const fontBoldNum = addObj(
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
  );

  const pageObjNums: number[] = [];
  for (const pageCmds of pages) {
    const stream = pageCmds.join("\n");
    const contentNum = addObj(
      `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`,
    );
    const pageNum = addObj(
      `<< /Type /Page /Parent ${pagesObjNum} 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}]` +
        ` /Resources << /Font << /F1 ${fontRegularNum} 0 R /F2 ${fontBoldNum} 0 R >> >>` +
        ` /Contents ${contentNum} 0 R >>`,
    );
    pageObjNums.push(pageNum);
  }

  objects[catalogObjNum - 1] =
    `<< /Type /Catalog /Pages ${pagesObjNum} 0 R >>`;
  objects[pagesObjNum - 1] =
    `<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(" ")}] /Count ${pageObjNums.length} >>`;

  const chunks: string[] = ["%PDF-1.7\n%\xE2\xE3\xCF\xD3\n"];
  let offset = chunks[0].length;
  const offsets = [0];

  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(offset);
    const part = `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
    chunks.push(part);
    offset += part.length;
  }

  const xrefOffset = offset;
  chunks.push(`xref\n0 ${objects.length + 1}\n`);
  chunks.push("0000000000 65535 f \n");
  for (let i = 1; i < offsets.length; i += 1) {
    chunks.push(`${String(offsets[i]).padStart(10, "0")} 00000 n \n`);
  }

  chunks.push(
    `trailer\n<< /Size ${objects.length + 1} /Root ${catalogObjNum} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );

  const latin1 = chunks.join("");
  const out = new Uint8Array(latin1.length);
  for (let i = 0; i < latin1.length; i += 1) {
    out[i] = latin1.charCodeAt(i) & 0xff;
  }
  return out;
}

export function buildValidationReportFileName(originalFileName: string): string {
  const trimmed = originalFileName.trim() || "document.pdf";
  if (/\.pdf$/i.test(trimmed)) {
    return trimmed.replace(/\.pdf$/i, "-validation-report.pdf");
  }
  return `${trimmed}-validation-report.pdf`;
}

export async function generateValidationReportPdf(
  input: ValidationReportInput,
): Promise<{ bytes: Uint8Array; fileName: string; documentSha256: string }> {
  const hashBytes = await sha256Digest(input.pdfBytes);
  const documentSha256 = bytesToColonHex(hashBytes);
  const bytes = buildReportPdfBytes(input, documentSha256);
  return {
    bytes,
    fileName: buildValidationReportFileName(input.fileName),
    documentSha256,
  };
}

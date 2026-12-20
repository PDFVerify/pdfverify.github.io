import type { PDFDocumentProxy } from "pdfjs-dist/types/src/display/api";
import { verifySignaturePayload } from "@/lib/crypto/cms-verifier";
import { detectIndiaCcaIssuer } from "@/lib/crypto/india-cca-registry";
import type { ParsedX509Certificate } from "@/lib/crypto/x509";
import type { PreliminarySignatureReport } from "@/types/pdf";
import type {
  DocumentSignatureVerificationReport,
  VerifiedSignatureResult,
} from "@/types/signature";

/**
 * Extracts raw unencrypted `/Contents` bytes directly from the PDF ByteRange gap
 * (`originalBytes[a + b .. c]`).
 *
 * Why this matters: PDF.js 6.5 decrypts string values inside `/Type /Sig`
 * dictionaries on encrypted PDFs (such as **Indian e-Aadhaar** and password-protected
 * **PAN e-cards**), violating ISO 32000-1 §7.6.1 and corrupting valid CMS/PKCS#7
 * bytes into garbage. Reading directly from the untouched ByteRange gap bypasses
 * that decryption bug completely.
 */
export function extractRawCmsFromByteRangeGap(
  originalBytes: Uint8Array,
  byteRange: [number, number, number, number],
): Uint8Array | null {
  const [a, b, c] = byteRange;
  const gapStart = a + b;
  const gapEnd = c;
  if (gapStart < 0 || gapEnd <= gapStart || gapEnd > originalBytes.byteLength) {
    return null;
  }

  let cursor = gapStart;
  while (
    cursor < gapEnd &&
    (originalBytes[cursor] === 0x20 ||
      originalBytes[cursor] === 0x09 ||
      originalBytes[cursor] === 0x0a ||
      originalBytes[cursor] === 0x0d)
  ) {
    cursor += 1;
  }
  if (cursor >= gapEnd) {
    return null;
  }

  // Case 1: Hex string <3082...0000>
  if (originalBytes[cursor] === 0x3c /* '<' */) {
    cursor += 1;
    const nibbles: number[] = [];
    while (cursor < gapEnd && originalBytes[cursor] !== 0x3e /* '>' */) {
      const ch = originalBytes[cursor];
      cursor += 1;
      if (ch >= 0x30 && ch <= 0x39) {
        nibbles.push(ch - 0x30);
      } else if (ch >= 0x41 && ch <= 0x46) {
        nibbles.push(ch - 0x41 + 10);
      } else if (ch >= 0x61 && ch <= 0x66) {
        nibbles.push(ch - 0x61 + 10);
      }
    }
    if (nibbles.length === 0) {
      return null;
    }
    if (nibbles.length % 2 === 1) {
      nibbles.push(0);
    }
    const out = new Uint8Array(nibbles.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = (nibbles[i * 2] << 4) | nibbles[i * 2 + 1];
    }
    return out;
  }

  // Case 2: Literal byte string (...)
  if (originalBytes[cursor] === 0x28 /* '(' */) {
    cursor += 1;
    const bytes: number[] = [];
    let parenDepth = 1;
    while (cursor < gapEnd && parenDepth > 0) {
      const ch = originalBytes[cursor];
      cursor += 1;
      if (ch === 0x5c /* '\\' */) {
        if (cursor >= gapEnd) {
          break;
        }
        const esc = originalBytes[cursor];
        cursor += 1;
        if (esc === 0x6e /* 'n' */) bytes.push(0x0a);
        else if (esc === 0x72 /* 'r' */) bytes.push(0x0d);
        else if (esc === 0x74 /* 't' */) bytes.push(0x09);
        else if (esc === 0x62 /* 'b' */) bytes.push(0x08);
        else if (esc === 0x66 /* 'f' */) bytes.push(0x0c);
        else if (esc === 0x0a) {
          // line continuation
        } else if (esc === 0x0d) {
          if (cursor < gapEnd && originalBytes[cursor] === 0x0a) {
            cursor += 1;
          }
        } else if (esc >= 0x30 && esc <= 0x37) {
          let oct = esc - 0x30;
          for (let k = 0; k < 2 && cursor < gapEnd; k += 1) {
            const d = originalBytes[cursor];
            if (d >= 0x30 && d <= 0x37) {
              oct = (oct << 3) | (d - 0x30);
              cursor += 1;
            } else {
              break;
            }
          }
          bytes.push(oct & 0xff);
        } else {
          bytes.push(esc);
        }
      } else if (ch === 0x28 /* '(' */) {
        parenDepth += 1;
        bytes.push(ch);
      } else if (ch === 0x29 /* ')' */) {
        parenDepth -= 1;
        if (parenDepth > 0) {
          bytes.push(ch);
        }
      } else {
        bytes.push(ch);
      }
    }
    return bytes.length > 0 ? new Uint8Array(bytes) : null;
  }

  return null;
}

export async function verifyPdfDocumentSignatures(
  doc: PDFDocumentProxy,
  fileSize: number,
  signatures: PreliminarySignatureReport,
  now: Date = new Date(),
  trustedCertificates: ParsedX509Certificate[] = [],
  originalBytes?: Uint8Array,
): Promise<DocumentSignatureVerificationReport> {
  const signedFields = signatures.fields.filter(
    (field) => field.hasSignatureDictionary,
  );

  if (!globalThis.crypto?.subtle) {
    const errorResults: VerifiedSignatureResult[] = signedFields.map(
      (field) => ({
        fieldId: field.id,
        fieldName: field.fieldName,
        pageNumber: field.pageNumber,
        rect: field.rect ?? null,
        declaredSignerName: field.declaredSignerName ?? null,
        status: "error",
        summary:
          "Web Crypto API requires HTTPS (or localhost). Open PDFVerify over HTTPS to verify signatures on mobile.",
        subFilter: field.subFilter,
        filter: field.filter,
        digestAlgorithm: null,
        digestAlgorithmOid: null,
        signatureAlgorithm: null,
        signatureAlgorithmOid: null,
        hasSignedAttributes: false,
        digestCheck: {
          status: "error",
          computedHex: null,
          expectedHex: null,
          detail:
            "Browser disabled crypto.subtle on this insecure HTTP origin.",
        },
        cryptoCheck: {
          status: "error",
          detail:
            "Cryptographic verification requires a secure origin (HTTPS or localhost).",
        },
        byteRangeCheck: {
          valid: false,
          byteRange: field.byteRange ?? null,
          signedBytesLength: 0,
          coversWholeDocument: field.coversWholeDocument,
          modificationsAfterSignature: field.modificationsAfterSignature,
          trailingPaddingValid: null,
          issues: ["Open over HTTPS (or localhost) to run Web Crypto checks."],
        },
        signingTime: {
          declared: field.declaredSigningTime,
          cmsSigningTime: null,
          timestampToken: {
            present: false,
            note: "Not inspected (Web Crypto unavailable).",
          },
        },
        signerCertificate: null,
        certificateChain: {
          status: "missing",
          detail: "Web Crypto unavailable over plain HTTP on mobile.",
          embeddedCount: 0,
          links: [],
        },
        weakAlgorithmWarnings: [],
        warnings: [],
        errors: [
          "This browser blocked crypto.subtle because the page is served over plain HTTP instead of HTTPS.",
        ],
      }),
    );

    return {
      verifiedAt: now.toISOString(),
      totalSignedFields: errorResults.length,
      validCount: 0,
      validModifiedCount: 0,
      invalidCount: 0,
      unsupportedCount: 0,
      errorCount: errorResults.length,
      results: errorResults,
    };
  }

  const results: VerifiedSignatureResult[] = [];

  for (const field of signedFields) {
    let payload: { data: Uint8Array[]; pkcs7: Uint8Array } | null = null;
    try {
      payload = await doc.getSignatureData(field.id);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      results.push({
        fieldId: field.id,
        fieldName: field.fieldName,
        pageNumber: field.pageNumber,
        status: "error",
        summary: "Could not read signature bytes from PDF.js worker.",
        subFilter: field.subFilter,
        filter: field.filter,
        digestAlgorithm: null,
        digestAlgorithmOid: null,
        signatureAlgorithm: null,
        signatureAlgorithmOid: null,
        hasSignedAttributes: false,
        digestCheck: {
          status: "error",
          computedHex: null,
          expectedHex: null,
          detail: "Failed to fetch signed ByteRange bytes.",
        },
        cryptoCheck: {
          status: "error",
          detail: "Failed to fetch CMS/PKCS#7 bytes.",
        },
        byteRangeCheck: {
          valid: false,
          byteRange: field.byteRange ?? null,
          signedBytesLength: 0,
          coversWholeDocument: field.coversWholeDocument,
          modificationsAfterSignature: field.modificationsAfterSignature,
          trailingPaddingValid: null,
          issues: [`PDF.js getSignatureData failed: ${msg}`],
        },
        signingTime: {
          declared: field.declaredSigningTime,
          cmsSigningTime: null,
          timestampToken: {
            present: false,
            note: "Timestamp token could not be inspected.",
          },
        },
        signerCertificate: null,
        certificateChain: {
          status: "missing",
          detail: "No signer certificate could be inspected.",
          embeddedCount: 0,
          links: [],
        },
        weakAlgorithmWarnings: [],
        warnings: [],
        errors: [`Could not retrieve signature payload: ${msg}`],
      });
      continue;
    }

    if (!payload) {
      results.push({
        fieldId: field.id,
        fieldName: field.fieldName,
        pageNumber: field.pageNumber,
        status: "error",
        summary: "Signature payload was not found for this field ID.",
        subFilter: field.subFilter,
        filter: field.filter,
        digestAlgorithm: null,
        digestAlgorithmOid: null,
        signatureAlgorithm: null,
        signatureAlgorithmOid: null,
        hasSignedAttributes: false,
        digestCheck: {
          status: "missing",
          computedHex: null,
          expectedHex: null,
          detail: "PDF.js returned null for signature data.",
        },
        cryptoCheck: {
          status: "error",
          detail: "No CMS payload available.",
        },
        byteRangeCheck: {
          valid: false,
          byteRange: field.byteRange ?? null,
          signedBytesLength: 0,
          coversWholeDocument: field.coversWholeDocument,
          modificationsAfterSignature: field.modificationsAfterSignature,
          trailingPaddingValid: null,
          issues: ["Signature payload not returned by PDF.js."],
        },
        signingTime: {
          declared: field.declaredSigningTime,
          cmsSigningTime: null,
          timestampToken: {
            present: false,
            note: "No timestamp token inspected.",
          },
        },
        signerCertificate: null,
        certificateChain: {
          status: "missing",
          detail: "No signer certificate available.",
          embeddedCount: 0,
          links: [],
        },
        weakAlgorithmWarnings: [],
        warnings: [],
        errors: ["PDF.js returned null for getSignatureData."],
      });
      continue;
    }

    // On encrypted PDFs (e.g. e-Aadhaar, PAN e-cards), PDF.js mistakenly decrypts
    // /Contents inside /Type /Sig dicts. Prefer the raw untouched ByteRange gap!
    let pkcs7Bytes = payload.pkcs7;
    if (originalBytes && field.byteRange) {
      const rawCms = extractRawCmsFromByteRangeGap(
        originalBytes,
        field.byteRange,
      );
      if (rawCms && rawCms.length > 0) {
        pkcs7Bytes = rawCms;
      }
    }

    const verified = await verifySignaturePayload(
      {
        fieldId: field.id,
        fieldName: field.fieldName,
        pageNumber: field.pageNumber,
        filter: field.filter,
        subFilter: field.subFilter,
        declaredSigningTime: field.declaredSigningTime,
        byteRange: field.byteRange ?? null,
        coversWholeDocument: field.coversWholeDocument,
        modificationsAfterSignature: field.modificationsAfterSignature,
        fileSize,
        signedDataSpans: payload.data,
        pkcs7Bytes,
      },
      now,
      trustedCertificates,
    );
    results.push({
      ...verified,
      rect: field.rect ?? null,
      declaredSignerName: field.declaredSignerName ?? null,
      indiaCcaIssuer: detectIndiaCcaIssuer(verified),
    });
  }

  let validCount = 0;
  let validModifiedCount = 0;
  let invalidCount = 0;
  let unsupportedCount = 0;
  let errorCount = 0;

  for (const result of results) {
    switch (result.status) {
      case "valid":
        validCount += 1;
        break;
      case "valid-modified":
        validModifiedCount += 1;
        break;
      case "invalid":
        invalidCount += 1;
        break;
      case "unsupported":
        unsupportedCount += 1;
        break;
      case "error":
        errorCount += 1;
        break;
    }
  }

  return {
    verifiedAt: now.toISOString(),
    totalSignedFields: results.length,
    validCount,
    validModifiedCount,
    invalidCount,
    unsupportedCount,
    errorCount,
    results,
  };
}

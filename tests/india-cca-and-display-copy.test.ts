import { deflateSync } from "node:zlib";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import { detectIndiaCcaIssuer } from "@/lib/crypto/india-cca-registry";
import {
  assembleDisplayCopyPdf,
  buildDisplayCopyFileName,
  extractApSignatureLines,
  isEligibleForGreenTickDisplayCopy,
} from "@/lib/display-copy-pdf";
import {
  destroyPdfDocument,
  openPdfDocument,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import type { VerifiedSignatureResult } from "@/types/signature";

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

// Minimal 1x1 JPEG bytes for testing PDF image assembly structurally.
const TINY_JPEG = new Uint8Array([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);

describe("India CCA registry", () => {
  it("recognizes CCA India 2022, UIDAI, e-Mudhra, and TN e-District markers", () => {
    expect(
      detectIndiaCcaIssuer({
        signerCertificate: null,
        certificateChain: {
          status: "chain-valid-untrusted-root",
          detail: "",
          embeddedCount: 1,
          links: [
            {
              subject: "CCA India 2022",
              issuer: "CCA India 2022",
              serialNumberHex: "01",
              sha256Fingerprint: "AA",
              isSelfSigned: true,
              isCa: true,
              signatureValid: true,
              validityStatus: "valid",
            },
          ],
        },
      }),
    ).toBe("CCA India 2022");

    expect(
      detectIndiaCcaIssuer({
        signerCertificate: null,
        certificateChain: {
          status: "self-signed",
          detail: "",
          embeddedCount: 1,
          links: [
            {
              subject: "UIDAI",
              issuer: "e-Mudhra Sub CA",
              serialNumberHex: "02",
              sha256Fingerprint: "BB",
              isSelfSigned: false,
              isCa: false,
              signatureValid: true,
              validityStatus: "valid",
            },
          ],
        },
      }),
    ).toBe("UIDAI (e-Aadhaar)");

    expect(
      detectIndiaCcaIssuer({
        signerCertificate: null,
        certificateChain: {
          status: "self-signed",
          detail: "",
          embeddedCount: 1,
          links: [
            {
              subject: "Jane Doe",
              issuer: "Acme CA",
              serialNumberHex: "03",
              sha256Fingerprint: "CC",
              isSelfSigned: false,
              isCa: false,
              signatureValid: true,
              validityStatus: "valid",
            },
          ],
        },
      }),
    ).toBeNull();
  });
});

describe("Display copy PDF assembler", () => {
  it("builds a valid multi-page flattened display copy PDF readable by PDF.js", async () => {
    expect(buildDisplayCopyFileName("e-aadhaar.pdf")).toBe(
      "e-aadhaar-verified.pdf",
    );
    expect(buildDisplayCopyFileName("e-aadhaar.pdf", "compact", "a4")).toBe(
      "e-aadhaar-verified-compact-a4.pdf",
    );
    expect(buildDisplayCopyFileName("e-aadhaar.pdf", "ultra", "letter")).toBe(
      "e-aadhaar-verified-ultra-letter.pdf",
    );

    const bytes = assembleDisplayCopyPdf([
      {
        jpegBytes: TINY_JPEG,
        pixelWidth: 1,
        pixelHeight: 1,
        pageWidthPt: 595,
        pageHeightPt: 842,
      },
      {
        jpegBytes: TINY_JPEG,
        pixelWidth: 1,
        pixelHeight: 1,
        pageWidthPt: 612,
        pageHeightPt: 792,
        outputWidthPt: 595.28,
        outputHeightPt: 841.89,
      },
    ]);

    const doc = await openPdfDocument(bytes, nodePdfLoader);
    try {
      expect(doc.numPages).toBe(2);
      const page1 = await doc.getPage(1);
      const vp1 = page1.getViewport({ scale: 1 });
      expect(Math.round(vp1.width)).toBe(595);
      expect(Math.round(vp1.height)).toBe(842);
      page1.cleanup();

      const page2 = await doc.getPage(2);
      const vp2 = page2.getViewport({ scale: 1 });
      expect(Math.round(vp2.width)).toBe(595);
      expect(Math.round(vp2.height)).toBe(842);
      page2.cleanup();
    } finally {
      await destroyPdfDocument(doc);
    }
  });

  it("enforces strict all-checks-passed gate for green-tick display copy", () => {
    const baseResult: VerifiedSignatureResult = {
      fieldId: "1",
      fieldName: "Sig1",
      pageNumber: 1,
      status: "valid",
      summary: "",
      subFilter: "adbe.pkcs7.detached",
      filter: "Adobe.PPKLite",
      digestAlgorithm: "SHA-256",
      digestAlgorithmOid: "2.16.840.1.101.3.4.2.1",
      signatureAlgorithm: "ECDSA",
      signatureAlgorithmOid: "1.2.840.10045.4.3.2",
      hasSignedAttributes: true,
      digestCheck: {
        status: "match",
        computedHex: "AA",
        expectedHex: "AA",
        detail: "",
      },
      cryptoCheck: { status: "valid", detail: "" },
      byteRangeCheck: {
        valid: true,
        byteRange: [0, 10, 20, 10],
        signedBytesLength: 20,
        coversWholeDocument: true,
        modificationsAfterSignature: 0,
        trailingPaddingValid: true,
        issues: [],
      },
      signingTime: {
        declared: null,
        cmsSigningTime: null,
        timestampToken: { present: false, note: "" },
      },
      signerCertificate: null,
      certificateChain: {
        status: "trusted-local",
        detail: "",
        embeddedCount: 1,
        links: [],
      },
      weakAlgorithmWarnings: [],
      warnings: [],
      errors: [],
    };

    const makeReport = (
      overrides: Partial<VerifiedSignatureResult>,
      counts = {},
    ) => ({
      verifiedAt: "2026-12-20T00:00:00Z",
      totalSignedFields: 1,
      validCount: 1,
      validModifiedCount: 0,
      invalidCount: 0,
      unsupportedCount: 0,
      errorCount: 0,
      results: [{ ...baseResult, ...overrides }],
      ...counts,
    });

    // Passes automatically when every crypto & integrity check succeeds
    // (trusted-local OR cryptographically valid chain not yet added manually).
    expect(isEligibleForGreenTickDisplayCopy(makeReport({}))).toBe(true);
    expect(
      isEligibleForGreenTickDisplayCopy(
        makeReport({
          certificateChain: {
            ...baseResult.certificateChain,
            status: "self-signed",
          },
        }),
      ),
    ).toBe(true);
    expect(
      isEligibleForGreenTickDisplayCopy(
        makeReport({
          certificateChain: {
            ...baseResult.certificateChain,
            status: "chain-valid-untrusted-root",
          },
        }),
      ),
    ).toBe(true);

    // Blocked when certificate chain signature is invalid.
    expect(
      isEligibleForGreenTickDisplayCopy(
        makeReport({
          certificateChain: {
            ...baseResult.certificateChain,
            status: "chain-invalid",
          },
        }),
      ),
    ).toBe(false);

    // Blocked when modified after signing.
    expect(
      isEligibleForGreenTickDisplayCopy(
        makeReport(
          { status: "valid-modified" },
          { validCount: 0, validModifiedCount: 1 },
        ),
      ),
    ).toBe(false);

    // Blocked when tampered / invalid.
    expect(
      isEligibleForGreenTickDisplayCopy(
        makeReport({ status: "invalid" }, { validCount: 0, invalidCount: 1 }),
      ),
    ).toBe(false);
  });

  it("extracts verbatim /AP signature lines from FlateDecode Form XObject with indirect /Length", async () => {
    const apStreamContent = [
      "BT",
      "/F1 14 Tf",
      "2 58 Td",
      "(Signature Not Verified) Tj",
      "/F1 6 Tf",
      "0 -22 Td",
      "(Digitally Signed by RANJITHKUMAR101) Tj",
      "0 -8 Td",
      "(Date: 07-Jan-2024 (13:54:23)) Tj",
      "ET",
    ].join("\n");

    const compressed = deflateSync(Buffer.from(apStreamContent, "latin1"));
    const header = Buffer.from(
      "%PDF-1.7\n12 0 obj\n<< /Type /XObject /Subtype /Form /BBox [0 0 180 80] /Filter /FlateDecode /Length 99 0 R >>\nstream\n",
      "latin1",
    );
    const footer = Buffer.from(
      `\nendstream\nendobj\n99 0 obj\n${compressed.byteLength}\nendobj\n%%EOF\n`,
      "latin1",
    );
    const pdfBytes = new Uint8Array(Buffer.concat([header, compressed, footer]));

    const lines = await extractApSignatureLines(pdfBytes);
    expect(lines).not.toBeNull();
    expect(lines!.map((l) => l.text)).toEqual([
      "Signature Not Verified",
      "Digitally Signed by RANJITHKUMAR101",
      "Date: 07-Jan-2024 (13:54:23)",
    ]);
  });
});

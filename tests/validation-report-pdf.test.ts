import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  parseCertificateBytesList,
  parseTrustedStoreEntries,
} from "@/lib/crypto/trust-store";
import {
  destroyPdfDocument,
  inspectPdfDocument,
  openPdfDocument,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import { verifyPdfDocumentSignatures } from "@/lib/signature-verification";
import { generateValidationReportPdf } from "@/lib/validation-report-pdf";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

async function extractPdfText(pdfBytes: Uint8Array): Promise<string> {
  const doc = await openPdfDocument(pdfBytes, nodePdfLoader);
  try {
    const parts: string[] = [];
    for (let i = 1; i <= doc.numPages; i += 1) {
      const page = await doc.getPage(i);
      const content = await page.getTextContent();
      for (const item of content.items) {
        if ("str" in item && typeof item.str === "string") {
          parts.push(item.str);
        }
      }
      page.cleanup();
    }
    return parts.join(" ");
  } finally {
    await destroyPdfDocument(doc);
  }
}

describe("Validation report PDF generator", () => {
  it("generates a readable PDF report for a valid & locally trusted signature", async () => {
    const pdfBytes = readFixture("signed-valid-rsa.pdf");
    const doc = await openPdfDocument(pdfBytes, nodePdfLoader);
    let inspection;
    let initialVerification;
    try {
      inspection = await inspectPdfDocument(doc);
      initialVerification = await verifyPdfDocumentSignatures(
        doc,
        pdfBytes.byteLength,
        inspection.signatures,
      );
      const anchorBase64 =
        initialVerification.results[0].certificateChain.links[0].certDerBase64!;
      const trustedEntries = await parseCertificateBytesList(
        base64ToBytes(anchorBase64),
      );
      const parsedTrusted = await parseTrustedStoreEntries(trustedEntries);
      const trustedVerification = await verifyPdfDocumentSignatures(
        doc,
        pdfBytes.byteLength,
        inspection.signatures,
        new Date(),
        parsedTrusted,
      );

      const report = await generateValidationReportPdf({
        fileName: "contract.pdf",
        fileSize: pdfBytes.byteLength,
        pdfBytes,
        inspection,
        verification: trustedVerification,
      });

      expect(report.fileName).toBe("contract-validation-report.pdf");
      expect(report.documentSha256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

      const reportText = await extractPdfText(report.bytes);
      expect(reportText).toContain("SIGNATURE VALID AND TRUSTED (LOCAL STORE)");
      expect(reportText).toContain("contract.pdf");
      expect(reportText).toContain("Jane Doe (RSA Test)");
      expect(reportText).toContain("SignerSignature1");
      expect(reportText).toContain("Whole file");
    } finally {
      await destroyPdfDocument(doc);
    }
  });

  it("reports INVALID SIGNATURE DETECTED for a tampered signed PDF", async () => {
    const pdfBytes = readFixture("signed-tampered-rsa.pdf");
    const doc = await openPdfDocument(pdfBytes, nodePdfLoader);
    try {
      const inspection = await inspectPdfDocument(doc);
      const verification = await verifyPdfDocumentSignatures(
        doc,
        pdfBytes.byteLength,
        inspection.signatures,
      );

      const report = await generateValidationReportPdf({
        fileName: "tampered.pdf",
        fileSize: pdfBytes.byteLength,
        pdfBytes,
        inspection,
        verification,
      });

      const reportText = await extractPdfText(report.bytes);
      expect(reportText).toContain("INVALID SIGNATURE DETECTED");
      expect(reportText).toContain("MISMATCH");
    } finally {
      await destroyPdfDocument(doc);
    }
  });
});

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import {
  inspectPdfBytes,
  PdfInspectionException,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import { validatePdfBytes } from "@/lib/pdf-validation";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

describe("PDF inspection", () => {
  it("inspects a valid single-page PDF and reports no signature fields", async () => {
    const bytes = readFixture("simple.pdf");
    const validation = validatePdfBytes(bytes);
    expect(validation.valid).toBe(true);

    const result = await inspectPdfBytes(bytes, nodePdfLoader);

    expect(result.pageCount).toBe(1);
    expect(result.pdfVersion).toBe("1.7");
    expect(result.signatures.status).toBe("preliminary");
    expect(result.signatures.cryptographicallyVerified).toBe(false);
    expect(result.signatures.detectedFieldCount).toBe(0);
    expect(result.signatures.fieldsWithSignatureDictionaryCount).toBe(0);
    expect(result.signatures.fields).toEqual([]);
    expect(result.signatures.scannedPageCount).toBe(1);
  });

  it("extracts page count and document metadata from a multi-page PDF", async () => {
    const bytes = readFixture("multipage-with-metadata.pdf");

    const result = await inspectPdfBytes(bytes, nodePdfLoader);

    expect(result.pageCount).toBe(3);
    expect(result.metadata.title).toBe("SignPDF Test Document");
    expect(result.metadata.author).toBe("SignPDF QA");
    expect(result.metadata.subject).toBe("Inspection Fixture");
    expect(result.metadata.creator).toBe("Fixture Builder");
    expect(result.metadata.producer).toBe("SignPDF Test Suite");
    expect(result.metadata.creationDate).toBe("D:20261220100000Z");
    expect(result.metadata.modificationDate).toBe("D:20261220103000Z");
  });

  it("detects an unsigned signature field preliminarily without claiming cryptographic validity", async () => {
    const bytes = readFixture("unsigned-signature-field.pdf");

    const result = await inspectPdfBytes(bytes, nodePdfLoader);

    expect(result.pageCount).toBe(1);
    expect(result.signatures.status).toBe("preliminary");
    expect(result.signatures.cryptographicallyVerified).toBe(false);
    expect(result.signatures.detectedFieldCount).toBe(1);
    expect(result.signatures.fieldsWithSignatureDictionaryCount).toBe(0);
    expect(result.signatures.fields[0]?.fieldName).toBe("ApplicantSignature");
    expect(result.signatures.fields[0]?.pageNumber).toBe(1);
    expect(result.signatures.fields[0]?.hasSignatureDictionary).toBe(false);
  });

  it("preserves original caller bytes unchanged after inspection", async () => {
    const bytes = readFixture("simple.pdf");
    const originalCopy = bytes.slice();

    await inspectPdfBytes(bytes, nodePdfLoader);

    expect(bytes.byteLength).toBe(originalCopy.byteLength);
    expect(bytes).toEqual(originalCopy);
  });

  it("handles a corrupted PDF that passes header validation with a clear error", async () => {
    const bytes = readFixture("corrupted.pdf");

    // Header alone looks valid, so PDF.js must reject the corrupted body.
    const validation = validatePdfBytes(bytes);
    expect(validation.valid).toBe(true);

    await expect(inspectPdfBytes(bytes, nodePdfLoader)).rejects.toBeInstanceOf(
      PdfInspectionException,
    );

    try {
      await inspectPdfBytes(bytes, nodePdfLoader);
    } catch (error) {
      expect(error).toBeInstanceOf(PdfInspectionException);
      const inspectionException = error as PdfInspectionException;
      expect(inspectionException.inspectionError.code).toBe("INVALID_PDF");
      expect(inspectionException.inspectionError.message.length).toBeGreaterThan(
        0,
      );
    }
  });
});

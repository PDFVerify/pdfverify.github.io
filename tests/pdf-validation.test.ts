import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { MAX_FILE_SIZE_BYTES } from "@/lib/constants";
import {
  extractPdfHeaderVersion,
  hasValidPdfHeader,
  validatePdfBytes,
  validatePdfFile,
  validatePdfFileMetadata,
} from "@/lib/pdf-validation";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

describe("PDF validation", () => {
  it("accepts a valid PDF header and extracts version", () => {
    const bytes = readFixture("simple.pdf");

    expect(hasValidPdfHeader(bytes)).toBe(true);
    expect(extractPdfHeaderVersion(bytes)).toBe("1.7");

    const result = validatePdfBytes(bytes);
    expect(result.valid).toBe(true);
    if (result.valid) {
      expect(result.pdfVersion).toBe("1.7");
      expect(result.bytes.byteLength).toBe(bytes.byteLength);
    }
  });

  it("accepts a valid PDF File object including blank MIME type with .pdf extension", async () => {
    const bytes = readFixture("simple.pdf");
    const file = new File([bytes.slice().buffer], "sample.pdf", { type: "" });

    const result = await validatePdfFile(file);
    expect(result.valid).toBe(true);
  });

  it("rejects non-PDF file types", async () => {
    const bytes = readFixture("invalid.txt");
    const file = new File([bytes.slice().buffer], "notes.txt", {
      type: "text/plain",
    });

    const result = await validatePdfFile(file);
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.error.code).toBe("INVALID_FILE_TYPE");
    }
  });

  it("rejects files with a .pdf extension that lack a valid %PDF- header", async () => {
    const bytes = readFixture("fake-header.pdf");
    const file = new File([bytes.slice().buffer], "fake-header.pdf", {
      type: "application/pdf",
    });

    expect(hasValidPdfHeader(bytes)).toBe(false);

    const result = await validatePdfFile(file);
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.error.code).toBe("INVALID_PDF_HEADER");
    }
  });

  it("rejects an empty file", async () => {
    const bytes = readFixture("empty.pdf");
    const file = new File([bytes.slice().buffer], "empty.pdf", {
      type: "application/pdf",
    });

    const bytesResult = validatePdfBytes(bytes);
    expect(bytesResult.valid).toBe(false);
    if (!bytesResult.valid) {
      expect(bytesResult.error.code).toBe("EMPTY_FILE");
    }

    const fileResult = await validatePdfFile(file);
    expect(fileResult.valid).toBe(false);
    if (!fileResult.valid) {
      expect(fileResult.error.code).toBe("EMPTY_FILE");
    }
  });

  it("enforces the 20 MB maximum file size limit", () => {
    const exactLimitError = validatePdfFileMetadata({
      name: "exact-limit.pdf",
      size: MAX_FILE_SIZE_BYTES,
      type: "application/pdf",
    });
    expect(exactLimitError).toBeNull();

    const oversizedError = validatePdfFileMetadata({
      name: "too-large.pdf",
      size: MAX_FILE_SIZE_BYTES + 1,
      type: "application/pdf",
    });
    expect(oversizedError).not.toBeNull();
    expect(oversizedError?.code).toBe("FILE_TOO_LARGE");

    const oversizedBytes = new Uint8Array(MAX_FILE_SIZE_BYTES + 1);
    oversizedBytes.set([0x25, 0x50, 0x44, 0x46, 0x2d]);
    const bytesResult = validatePdfBytes(oversizedBytes);
    expect(bytesResult.valid).toBe(false);
    if (!bytesResult.valid) {
      expect(bytesResult.error.code).toBe("FILE_TOO_LARGE");
    }
  });
});

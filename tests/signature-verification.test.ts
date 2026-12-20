import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import { verifySignaturePayload } from "@/lib/crypto/cms-verifier";
import {
  destroyPdfDocument,
  inspectPdfDocument,
  openPdfDocument,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import {
  extractRawCmsFromByteRangeGap,
  verifyPdfDocumentSignatures,
} from "@/lib/signature-verification";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

async function inspectAndVerifyFixture(name: string, now?: Date) {
  const bytes = readFixture(name);
  const doc = await openPdfDocument(bytes, nodePdfLoader);
  try {
    const inspection = await inspectPdfDocument(doc);
    const verification = await verifyPdfDocumentSignatures(
      doc,
      bytes.byteLength,
      inspection.signatures,
      now,
    );
    return { inspection, verification, byteLength: bytes.byteLength };
  } finally {
    await destroyPdfDocument(doc);
  }
}

describe("Cryptographic PDF signature verification", () => {
  it("verifies a valid self-signed RSA-2048 SHA-256 detached signature", async () => {
    const { inspection, verification } = await inspectAndVerifyFixture(
      "signed-valid-rsa.pdf",
    );

    expect(inspection.signatures.fieldsWithSignatureDictionaryCount).toBe(1);
    expect(verification.totalSignedFields).toBe(1);
    expect(verification.validCount).toBe(1);
    expect(verification.invalidCount).toBe(0);

    const result = verification.results[0];
    expect(result.status).toBe("valid");
    expect(result.fieldName).toBe("SignerSignature1");
    expect(result.pageNumber).toBe(1);
    expect(result.subFilter).toBe("adbe.pkcs7.detached");
    expect(result.digestAlgorithm).toBe("SHA-256");
    expect(result.digestCheck.status).toBe("match");
    expect(result.cryptoCheck.status).toBe("valid");
    expect(result.byteRangeCheck.valid).toBe(true);
    expect(result.byteRangeCheck.coversWholeDocument).toBe(true);
    expect(result.byteRangeCheck.trailingPaddingValid).toBe(true);

    expect(result.signerCertificate).not.toBeNull();
    expect(result.signerCertificate?.subject.commonName).toBe(
      "Jane Doe (RSA Test)",
    );
    expect(result.signerCertificate?.subject.organization).toBe("SignPDF QA");
    expect(result.signerCertificate?.publicKeyAlgorithm).toBe("RSA");
    expect(result.signerCertificate?.publicKeyDetails).toBe("2048-bit");
    expect(result.signerCertificate?.isSelfSigned).toBe(true);
    expect(result.signerCertificate?.validityStatus).toBe("valid");
    expect(result.signerCertificate?.sha256Fingerprint).toMatch(
      /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/,
    );

    expect(result.certificateChain.status).toBe("self-signed");
    expect(result.certificateChain.links).toHaveLength(1);
    expect(result.certificateChain.links[0]?.signatureValid).toBe(true);
    expect(result.signingTime.cmsSigningTime).not.toBeNull();
    expect(result.weakAlgorithmWarnings).toEqual([]);
  });

  it("detects a tampered signed PDF as invalid due to digest mismatch", async () => {
    const { verification } = await inspectAndVerifyFixture(
      "signed-tampered-rsa.pdf",
    );

    expect(verification.totalSignedFields).toBe(1);
    expect(verification.invalidCount).toBe(1);

    const result = verification.results[0];
    expect(result.status).toBe("invalid");
    expect(result.digestCheck.status).toBe("mismatch");
    expect(result.digestCheck.computedHex).not.toBe(
      result.digestCheck.expectedHex,
    );
    // The CMS signature over the original signedAttrs is still intact,
    // which precisely proves the PDF bytes changed after signing.
    expect(result.cryptoCheck.status).toBe("valid");
  });

  it("flags an incremental update appended after signing as valid-modified", async () => {
    const { verification } = await inspectAndVerifyFixture(
      "signed-modified-after-rsa.pdf",
    );

    expect(verification.totalSignedFields).toBe(1);
    expect(verification.validModifiedCount).toBe(1);

    const result = verification.results[0];
    expect(result.status).toBe("valid-modified");
    expect(result.digestCheck.status).toBe("match");
    expect(result.cryptoCheck.status).toBe("valid");
    expect(result.byteRangeCheck.valid).toBe(true);
    expect(result.byteRangeCheck.coversWholeDocument).toBe(false);
    expect(result.byteRangeCheck.modificationsAfterSignature).toBe(1);
  });

  it("verifies an ECDSA P-256 signature and embedded CA certificate chain", async () => {
    const { verification } = await inspectAndVerifyFixture(
      "signed-valid-ecdsa-chain.pdf",
    );

    expect(verification.totalSignedFields).toBe(1);
    expect(verification.validCount).toBe(1);

    const result = verification.results[0];
    expect(result.status).toBe("valid");
    expect(result.digestAlgorithm).toBe("SHA-256");
    expect(result.digestCheck.status).toBe("match");
    expect(result.cryptoCheck.status).toBe("valid");

    expect(result.signerCertificate?.subject.commonName).toBe(
      "Alice Smith (ECDSA)",
    );
    expect(result.signerCertificate?.issuer.commonName).toBe("SignPDF Root CA");
    expect(result.signerCertificate?.publicKeyAlgorithm).toBe("ECDSA");
    expect(result.signerCertificate?.publicKeyDetails).toBe("P-256");
    expect(result.signerCertificate?.isSelfSigned).toBe(false);
    expect(result.signerCertificate?.isCa).toBe(false);
    expect(result.signerCertificate?.keyUsages).toContain("Digital Signature");
    expect(result.signerCertificate?.keyUsages).toContain("Non-Repudiation");
    expect(result.signerCertificate?.subjectAltNames).toContain(
      "alice@example.com",
    );

    expect(result.certificateChain.status).toBe("chain-valid-untrusted-root");
    expect(result.certificateChain.embeddedCount).toBe(2);
    expect(result.certificateChain.links).toHaveLength(2);
    expect(result.certificateChain.links[0]?.signatureValid).toBe(true);
    expect(result.certificateChain.links[1]?.signatureValid).toBe(true);
    expect(result.certificateChain.links[1]?.isSelfSigned).toBe(true);
    expect(result.certificateChain.links[1]?.isCa).toBe(true);
  });

  it("marks certificate as expired when evaluated past notAfter date", async () => {
    const futureDate = new Date("2035-01-01T00:00:00Z");
    const { verification } = await inspectAndVerifyFixture(
      "signed-valid-rsa.pdf",
      futureDate,
    );

    const result = verification.results[0];
    expect(result.signerCertificate?.validityStatus).toBe("expired");
    expect(result.warnings.some((w) => w.includes("expired"))).toBe(true);
  });

  it("reports zero signed fields for an unsigned signature field fixture", async () => {
    const { verification } = await inspectAndVerifyFixture(
      "unsigned-signature-field.pdf",
    );

    expect(verification.totalSignedFields).toBe(0);
    expect(verification.results).toEqual([]);
  });

  it("handles unsupported SubFilter and malformed CMS payloads cleanly", async () => {
    const unsupported = await verifySignaturePayload({
      fieldId: "legacy-1",
      fieldName: "LegacySig",
      pageNumber: 1,
      filter: "Adobe.PPKLite",
      subFilter: "adbe.x509.rsa_sha1",
      declaredSigningTime: null,
      byteRange: [0, 10, 20, 10],
      coversWholeDocument: true,
      modificationsAfterSignature: 0,
      fileSize: 30,
      signedDataSpans: [new Uint8Array(10), new Uint8Array(10)],
      pkcs7Bytes: new Uint8Array([0x30, 0x00]),
    });
    expect(unsupported.status).toBe("unsupported");

    const malformed = await verifySignaturePayload({
      fieldId: "bad-1",
      fieldName: "BadSig",
      pageNumber: 1,
      filter: "Adobe.PPKLite",
      subFilter: "adbe.pkcs7.detached",
      declaredSigningTime: null,
      byteRange: [0, 10, 20, 10],
      coversWholeDocument: true,
      modificationsAfterSignature: 0,
      fileSize: 30,
      signedDataSpans: [new Uint8Array(10), new Uint8Array(10)],
      pkcs7Bytes: new Uint8Array([0xff, 0xff, 0xff]),
    });
    expect(malformed.status).toBe("invalid");
    expect(malformed.errors.length).toBeGreaterThan(0);

    const emptyContents = await verifySignaturePayload({
      fieldId: "empty-1",
      fieldName: "EmptySig",
      pageNumber: 1,
      filter: "Adobe.PPKLite",
      subFilter: "adbe.pkcs7.detached",
      declaredSigningTime: null,
      byteRange: [0, 10, 20, 10],
      coversWholeDocument: true,
      modificationsAfterSignature: 0,
      fileSize: 30,
      signedDataSpans: [new Uint8Array(10), new Uint8Array(10)],
      pkcs7Bytes: new Uint8Array(0),
    });
    expect(emptyContents.status).toBe("invalid");
  });

  it("extracts raw unencrypted CMS bytes directly from ByteRange gap (e-Aadhaar encrypted PDF fix)", () => {
    const hexPdf = new TextEncoder().encode("PREFIX<30 82 01 0A 00 00>SUFFIX");
    const hexCms = extractRawCmsFromByteRangeGap(hexPdf, [0, 6, 25, 6]);
    expect(hexCms).toEqual(new Uint8Array([0x30, 0x82, 0x01, 0x0a, 0x00, 0x00]));

    const litPdf = new TextEncoder().encode("PREFIX(\\060\\202\\(hi\\))SUFFIX");
    const litCms = extractRawCmsFromByteRangeGap(litPdf, [0, 6, 22, 6]);
    expect(litCms).toEqual(new Uint8Array([0x30, 0x82, 0x28, 0x68, 0x69, 0x29]));
  });
});

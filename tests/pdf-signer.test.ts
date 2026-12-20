import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import { parseAsn1 } from "@/lib/crypto/asn1";
import {
  destroyPdfDocument,
  inspectPdfDocument,
  openPdfDocument,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import { signPdfBytes } from "@/lib/pdf-signer";
import { verifyPdfDocumentSignatures } from "@/lib/signature-verification";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

async function inspectAndVerifyBytes(bytes: Uint8Array) {
  const doc = await openPdfDocument(bytes, nodePdfLoader);
  try {
    const inspection = await inspectPdfDocument(doc);
    const verification = await verifyPdfDocumentSignatures(
      doc,
      bytes.byteLength,
      inspection.signatures,
    );
    return { inspection, verification };
  } finally {
    await destroyPdfDocument(doc);
  }
}

describe("Local PDF signing (incremental update + CMS/PKCS#7)", () => {
  it("signs simple.pdf with ECDSA P-256, preserves original bytes, and verifies cleanly", async () => {
    const original = readFixture("simple.pdf");

    const signed = await signPdfBytes(original, "simple.pdf", {
      signerName: "Jane Signer",
      organization: "SignPDF Local",
      email: "jane@signpdf.local",
      reason: "Approved Contract",
      location: "Austin, TX",
      algorithm: "ECDSA-P256",
      placement: { pageNumber: 1, x: 360, y: 40, width: 210, height: 74 },
    });

    expect(signed.suggestedFileName).toBe("simple-signed.pdf");
    // Original file bytes must remain an untouched prefix.
    expect(signed.signedBytes.byteLength).toBeGreaterThan(original.byteLength);
    expect(signed.signedBytes.subarray(0, original.byteLength)).toEqual(original);

    const { inspection, verification } = await inspectAndVerifyBytes(
      signed.signedBytes,
    );
    expect(inspection.pageCount).toBe(1);
    expect(verification.totalSignedFields).toBe(1);
    expect(verification.validCount).toBe(1);

    const sig = verification.results[0];
    expect(sig.status).toBe("valid");
    expect(sig.digestCheck.status).toBe("match");
    expect(sig.cryptoCheck.status).toBe("valid");
    expect(sig.byteRangeCheck.valid).toBe(true);
    expect(sig.byteRangeCheck.coversWholeDocument).toBe(true);
    expect(sig.byteRangeCheck.trailingPaddingValid).toBe(true);
    expect(sig.signerCertificate?.subject.commonName).toBe("Jane Signer");
    expect(sig.signerCertificate?.subject.organization).toBe("SignPDF Local");
    expect(sig.signerCertificate?.subject.email).toBe("jane@signpdf.local");
    expect(sig.signerCertificate?.subjectAltNames).toContain(
      "jane@signpdf.local",
    );
    expect(sig.signerCertificate?.publicKeyAlgorithm).toBe("ECDSA");
    expect(sig.signerCertificate?.publicKeyDetails).toBe("P-256");
    expect(sig.signerCertificate?.sha256Fingerprint).toBe(
      signed.certificateFingerprint,
    );
    expect(sig.signerCertificate?.keyUsages).toContain("Digital Signature");
    expect(sig.signerCertificate?.keyUsages).toContain("Non-Repudiation");
  });

  it("signs page 2 of a multi-page PDF with RSA-2048 and verifies cleanly", async () => {
    const original = readFixture("multipage-with-metadata.pdf");

    const signed = await signPdfBytes(original, "report.pdf", {
      signerName: "Bob Reviewer",
      reason: "QA Sign-Off",
      algorithm: "RSA-2048",
      placement: { pageNumber: 2, x: 40, y: 40, width: 210, height: 74 },
    });

    expect(signed.suggestedFileName).toBe("report-signed.pdf");

    const { inspection, verification } = await inspectAndVerifyBytes(
      signed.signedBytes,
    );
    expect(inspection.pageCount).toBe(3);
    expect(inspection.metadata.title).toBe("SignPDF Test Document");
    expect(verification.totalSignedFields).toBe(1);
    expect(verification.validCount).toBe(1);

    const sig = verification.results[0];
    expect(sig.status).toBe("valid");
    expect(sig.pageNumber).toBe(2);
    expect(sig.signerCertificate?.publicKeyAlgorithm).toBe("RSA");
    expect(sig.signerCertificate?.publicKeyDetails).toBe("2048-bit");
  });

  it("supports co-signing an already signed PDF without breaking the first signature", async () => {
    const alreadySigned = readFixture("signed-valid-rsa.pdf");

    const coSigned = await signPdfBytes(alreadySigned, "already.pdf", {
      signerName: "Second Signer",
      reason: "Counter-signature",
      algorithm: "ECDSA-P256",
      placement: { pageNumber: 1, x: 360, y: 40, width: 210, height: 74 },
    });

    const { verification } = await inspectAndVerifyBytes(coSigned.signedBytes);
    expect(verification.totalSignedFields).toBe(2);
    expect(verification.validCount).toBe(1);
    expect(verification.validModifiedCount).toBe(1);
    expect(verification.invalidCount).toBe(0);

    const newest = verification.results.find(
      (r) => r.signerCertificate?.subject.commonName === "Second Signer",
    );
    const original = verification.results.find(
      (r) => r.signerCertificate?.subject.commonName === "Jane Doe (RSA Test)",
    );

    expect(newest?.status).toBe("valid");
    expect(newest?.byteRangeCheck.coversWholeDocument).toBe(true);
    expect(original?.status).toBe("valid-modified");
    expect(original?.digestCheck.status).toBe("match");
    expect(original?.cryptoCheck.status).toBe("valid");
  });

  it("detects tampering of a PDF signed by SignPDF", async () => {
    const original = readFixture("simple.pdf");
    const signed = await signPdfBytes(original, "simple.pdf", {
      signerName: "Integrity Check",
      algorithm: "ECDSA-P256",
      placement: { pageNumber: 1, x: 360, y: 40, width: 210, height: 74 },
    });

    const tampered = signed.signedBytes.slice();
    tampered[20] ^= 0xff; // Flip one byte inside the signed original range

    const { verification } = await inspectAndVerifyBytes(tampered);
    expect(verification.totalSignedFields).toBe(1);
    expect(verification.invalidCount).toBe(1);
    expect(verification.results[0].status).toBe("invalid");
    expect(verification.results[0].digestCheck.status).toBe("mismatch");
  });

  it("produces CMS/PKCS#7 DER accepted by OpenSSL cms -verify", async () => {
    const original = readFixture("simple.pdf");
    const signed = await signPdfBytes(original, "simple.pdf", {
      signerName: "OpenSSL Interop",
      algorithm: "RSA-2048",
      placement: { pageNumber: 1, x: 360, y: 40, width: 210, height: 74 },
    });

    const doc = await openPdfDocument(signed.signedBytes, nodePdfLoader);
    let sigData: { data: Uint8Array[]; pkcs7: Uint8Array } | null = null;
    try {
      const inspection = await inspectPdfDocument(doc);
      const id = inspection.signatures.fields[0].id;
      sigData = await doc.getSignatureData(id);
    } finally {
      await destroyPdfDocument(doc);
    }
    expect(sigData).not.toBeNull();

    const tmpDir = mkdtempSync(join(tmpdir(), "signpdf-openssl-verify-"));
    try {
      const contentPath = join(tmpDir, "content.bin");
      const cmsPath = join(tmpDir, "sig.der");
      const certPath = join(tmpDir, "cert.pem");

      const content = new Uint8Array(
        sigData!.data[0].length + sigData!.data[1].length,
      );
      content.set(sigData!.data[0], 0);
      content.set(sigData!.data[1], sigData!.data[0].length);

      writeFileSync(contentPath, content);
      writeFileSync(cmsPath, sigData!.pkcs7);
      writeFileSync(certPath, signed.certificatePem);

      // Slice exact outer ASN.1 ContentInfo DER (preserving any legitimate trailing 0x00 byte inside the signature).
      const cmsBytes = sigData!.pkcs7;
      const cmsNode = parseAsn1(cmsBytes, 0, cmsBytes.length);
      writeFileSync(cmsPath, cmsBytes.subarray(0, cmsNode.end));

      // -noverify checks cryptographic CMS signature + digest without OS CA store.
      expect(() =>
        execFileSync(
          "openssl",
          [
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            cmsPath,
            "-content",
            contentPath,
            "-certfile",
            certPath,
            "-noverify",
            "-out",
            join(tmpDir, "verified.out"),
          ],
          { stdio: "pipe" },
        ),
      ).not.toThrow();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

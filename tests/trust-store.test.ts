import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as pdfjsLegacy from "pdfjs-dist/legacy/build/pdf.mjs";
import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  certBase64ToPem,
  mergeTrustedCertificates,
  parseCertificateBytesList,
  parseTrustedStoreEntries,
  type TrustedCertificateEntry,
} from "@/lib/crypto/trust-store";
import {
  destroyPdfDocument,
  inspectPdfDocument,
  openPdfDocument,
  type PdfDocumentLoader,
} from "@/lib/pdf-inspector";
import { verifyPdfDocumentSignatures } from "@/lib/signature-verification";

const fixturesDir = resolve(process.cwd(), "tests/fixtures");

function readFixture(name: string): Uint8Array {
  return new Uint8Array(readFileSync(resolve(fixturesDir, name)));
}

const nodePdfLoader: PdfDocumentLoader = (params) =>
  pdfjsLegacy.getDocument(params);

async function verifyFixtureWithTrust(
  name: string,
  trustedEntries: TrustedCertificateEntry[] = [],
) {
  const bytes = readFixture(name);
  const doc = await openPdfDocument(bytes, nodePdfLoader);
  try {
    const inspection = await inspectPdfDocument(doc);
    const parsedTrusted = await parseTrustedStoreEntries(trustedEntries);
    return await verifyPdfDocumentSignatures(
      doc,
      bytes.byteLength,
      inspection.signatures,
      new Date(),
      parsedTrusted,
    );
  } finally {
    await destroyPdfDocument(doc);
  }
}

describe("Local Trust Store", () => {
  it("turns a valid self-signed RSA signature into trusted-local after trusting its cert", async () => {
    const initial = await verifyFixtureWithTrust("signed-valid-rsa.pdf");
    expect(initial.results[0].status).toBe("valid");
    expect(initial.results[0].certificateChain.status).toBe("self-signed");

    const anchorBase64 = initial.results[0].certificateChain.links[0].certDerBase64!;
    const pem = certBase64ToPem(anchorBase64);
    const parsedEntries = await parseCertificateBytesList(
      new TextEncoder().encode(pem),
    );
    expect(parsedEntries).toHaveLength(1);
    expect(parsedEntries[0].sha256Fingerprint).toBe(
      initial.results[0].signerCertificate?.sha256Fingerprint,
    );

    const trusted = await verifyFixtureWithTrust(
      "signed-valid-rsa.pdf",
      parsedEntries,
    );
    expect(trusted.results[0].status).toBe("valid");
    expect(trusted.results[0].certificateChain.status).toBe("trusted-local");
  });

  it("turns an ECDSA chain into trusted-local when its Root CA (DER) is trusted", async () => {
    const initial = await verifyFixtureWithTrust("signed-valid-ecdsa-chain.pdf");
    expect(initial.results[0].certificateChain.status).toBe(
      "chain-valid-untrusted-root",
    );
    expect(initial.results[0].certificateChain.links).toHaveLength(2);

    const rootCaLink = initial.results[0].certificateChain.links[1];
    const rootDer = base64ToBytes(rootCaLink.certDerBase64!);
    const parsedEntries = await parseCertificateBytesList(rootDer);
    expect(parsedEntries[0].commonName).toBe("SignPDF Root CA");

    const trusted = await verifyFixtureWithTrust(
      "signed-valid-ecdsa-chain.pdf",
      parsedEntries,
    );
    expect(trusted.results[0].status).toBe("valid");
    expect(trusted.results[0].certificateChain.status).toBe("trusted-local");
  });

  it("NEVER marks a tampered PDF valid even when its signer certificate is trusted", async () => {
    const initial = await verifyFixtureWithTrust("signed-valid-rsa.pdf");
    const anchorBase64 = initial.results[0].certificateChain.links[0].certDerBase64!;
    const parsedEntries = await parseCertificateBytesList(
      base64ToBytes(anchorBase64),
    );

    const tamperedWithTrust = await verifyFixtureWithTrust(
      "signed-tampered-rsa.pdf",
      parsedEntries,
    );
    expect(tamperedWithTrust.results[0].status).toBe("invalid");
    expect(tamperedWithTrust.results[0].digestCheck.status).toBe("mismatch");
  });

  it("respects trustedRoot: false flag when parsing local trust store entries", async () => {
    const initial = await verifyFixtureWithTrust("signed-valid-rsa.pdf");
    const anchorBase64 = initial.results[0].certificateChain.links[0].certDerBase64!;
    const parsedEntries = await parseCertificateBytesList(
      base64ToBytes(anchorBase64),
    );
    const disabledRoot: TrustedCertificateEntry = {
      ...parsedEntries[0],
      trustFlags: {
        trustedRoot: false,
        signingDocuments: true,
        certifiedDocuments: false,
      },
    };

    const result = await verifyFixtureWithTrust("signed-valid-rsa.pdf", [
      disabledRoot,
    ]);
    expect(result.results[0].status).toBe("valid");
    expect(result.results[0].certificateChain.status).toBe("self-signed");
  });

  it("deduplicates certificates by SHA-256 fingerprint", () => {
    const entry: TrustedCertificateEntry = {
      sha256Fingerprint: "AA:BB",
      commonName: "Test CA",
      subjectFormatted: "CN=Test CA",
      issuerFormatted: "CN=Test CA",
      notAfter: null,
      certDerBase64: "AA==",
      addedAt: "2026-12-20T00:00:00.000Z",
    };
    expect(mergeTrustedCertificates([entry], [entry])).toHaveLength(1);
  });
});

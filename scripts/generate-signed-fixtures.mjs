import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixturesDir = resolve(rootDir, "tests/fixtures");

const CONTENTS_HEX_LENGTH = 16384; // 8192 bytes reserved for DER CMS + zero padding

function buildSignablePdf({
  title,
  bodyLine,
  fieldName,
  signerName,
  reason,
  location,
  signingTime = "D:20261220070000Z",
  subFilter = "adbe.pkcs7.detached",
}) {
  const streamText = [
    "BT",
    "/F1 20 Tf",
    "72 720 Td",
    `(${title}) Tj`,
    "0 -32 Td",
    "/F1 12 Tf",
    `(${bodyLine}) Tj`,
    "0 -24 Td",
    `(Signed by: ${signerName}) Tj`,
    "0 -18 Td",
    `(Reason: ${reason}) Tj`,
    "ET",
  ].join("\n");

  const placeholderRange = "[0000000000 0000000000 0000000000 0000000000]";
  const placeholderContents = `<${"0".repeat(CONTENTS_HEX_LENGTH)}>`;

  const objects = [
    "<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R /Annots [7 0 R] >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    `<< /Length ${Buffer.byteLength(streamText, "latin1")} >>\nstream\n${streamText}\nendstream`,
    "<< /Fields [7 0 R] /SigFlags 3 >>",
    `<< /Type /Annot /Subtype /Widget /FT /Sig /T (${fieldName}) /Rect [72 540 340 595] /P 3 0 R /F 4 /V 8 0 R >>`,
    `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /${subFilter} /Name (${signerName}) /Reason (${reason}) /Location (${location}) /M (${signingTime}) /ByteRange ${placeholderRange} /Contents ${placeholderContents} >>`,
  ];

  const chunks = [];
  let offset = 0;
  const push = (text) => {
    const buf = Buffer.from(text, "latin1");
    chunks.push(buf);
    offset += buf.byteLength;
  };

  push("%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
  const offsets = [0];
  for (let i = 0; i < objects.length; i += 1) {
    offsets.push(offset);
    push(`${i + 1} 0 obj\n${objects[i]}\nendobj\n`);
  }

  const xrefOffset = offset;
  push(`xref\n0 ${objects.length + 1}\n`);
  push("0000000000 65535 f \n");
  for (let i = 1; i < offsets.length; i += 1) {
    push(`${String(offsets[i]).padStart(10, "0")} 00000 n \n`);
  }

  push(
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );

  const rawPdf = Buffer.concat(chunks);
  const rawStr = rawPdf.toString("latin1");

  const contentsTokenIndex = rawStr.indexOf("/Contents <");
  const hexStart = contentsTokenIndex + "/Contents <".length;
  const hexEnd = hexStart + CONTENTS_HEX_LENGTH;
  const byteRangeTokenIndex = rawStr.indexOf("/ByteRange ");
  const brStart = byteRangeTokenIndex + "/ByteRange ".length;

  const byteRange = [
    0,
    hexStart - 1, // includes bytes right before '<'
    hexEnd + 1, // starts right after '>'
    rawPdf.length - (hexEnd + 1),
  ];

  const formattedBr = `[${String(byteRange[0]).padStart(10, "0")} ${String(byteRange[1]).padStart(10, "0")} ${String(byteRange[2]).padStart(10, "0")} ${String(byteRange[3]).padStart(10, "0")}]`;
  if (formattedBr.length !== placeholderRange.length) {
    throw new Error("ByteRange placeholder length mismatch.");
  }

  const pdfWithBr = Buffer.from(rawPdf);
  Buffer.from(formattedBr, "latin1").copy(pdfWithBr, brStart);

  return {
    pdf: pdfWithBr,
    byteRange,
    hexStart,
    hexEnd,
  };
}

function signPdfBuffer(pdfInfo, { certPath, keyPath, chainPath = null, tmpDir }) {
  const { pdf, byteRange, hexStart } = pdfInfo;
  const dataToSign = Buffer.concat([
    pdf.subarray(byteRange[0], byteRange[0] + byteRange[1]),
    pdf.subarray(byteRange[2], byteRange[2] + byteRange[3]),
  ]);

  const inputPath = join(tmpDir, "data.bin");
  const outPath = join(tmpDir, "sig.der");
  writeFileSync(inputPath, dataToSign);

  const args = [
    "cms",
    "-sign",
    "-binary",
    "-in",
    inputPath,
    "-signer",
    certPath,
    "-inkey",
    keyPath,
    "-md",
    "sha256",
    "-outform",
    "DER",
    "-out",
    outPath,
  ];
  if (chainPath) {
    args.push("-certfile", chainPath);
  }

  execFileSync("openssl", args, { stdio: "pipe" });

  const cmsDer = readFileSync(outPath);
  const cmsHex = cmsDer.toString("hex").toUpperCase();
  if (cmsHex.length > CONTENTS_HEX_LENGTH) {
    throw new Error(
      `CMS signature (${cmsHex.length} hex chars) exceeded reserved slot (${CONTENTS_HEX_LENGTH}).`,
    );
  }

  const signedPdf = Buffer.from(pdf);
  Buffer.from(cmsHex, "latin1").copy(signedPdf, hexStart);
  return signedPdf;
}

function appendIncrementalUpdate(signedPdf) {
  // Append a valid PDF incremental update adding an /Info object.
  const prevXrefMatch = /startxref\n(\d+)\n%%EOF\n$/.exec(
    signedPdf.toString("latin1"),
  );
  if (!prevXrefMatch) {
    throw new Error("Could not locate startxref in signed PDF.");
  }
  const prevXrefOffset = Number(prevXrefMatch[1]);
  const newObjOffset = signedPdf.length;
  const infoObj = "9 0 obj\n<< /Producer (Incremental Updater) >>\nendobj\n";
  const xrefOffset = newObjOffset + Buffer.byteLength(infoObj, "latin1");
  const update =
    `${infoObj}` +
    `xref\n9 1\n` +
    `${String(newObjOffset).padStart(10, "0")} 00000 n \n` +
    `trailer\n<< /Size 10 /Root 1 0 R /Info 9 0 R /Prev ${prevXrefOffset} >>\n` +
    `startxref\n${xrefOffset}\n%%EOF\n`;

  return Buffer.concat([signedPdf, Buffer.from(update, "latin1")]);
}

const tmpDir = mkdtempSync(join(tmpdir(), "signpdf-fixtures-"));
try {
  // 1. Generate self-signed RSA-2048 certificate
  const rsaKey = join(tmpDir, "rsa.key");
  const rsaCert = join(tmpDir, "rsa.crt");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    rsaKey,
    "-out",
    rsaCert,
    "-days",
    "365",
    "-nodes",
    "-subj",
    "/C=US/O=SignPDF QA/CN=Jane Doe (RSA Test)",
  ]);

  const rsaPdfInfo = buildSignablePdf({
    title: "SignPDF Cryptographic Verification Sample",
    bodyLine: "This document is signed locally with RSA-2048 and SHA-256.",
    fieldName: "SignerSignature1",
    signerName: "Jane Doe",
    reason: "Document Approval",
    location: "San Francisco, CA",
  });

  const signedValidRsa = signPdfBuffer(rsaPdfInfo, {
    certPath: rsaCert,
    keyPath: rsaKey,
    tmpDir,
  });
  writeFileSync(resolve(fixturesDir, "signed-valid-rsa.pdf"), signedValidRsa);

  // 2. Tampered copy (alter one character inside the signed content stream)
  const tamperedRsa = Buffer.from(signedValidRsa);
  const needle = Buffer.from("Document Approval", "latin1");
  const needleIdx = tamperedRsa.indexOf(needle);
  if (needleIdx === -1) {
    throw new Error("Could not find needle to tamper.");
  }
  tamperedRsa[needleIdx] = "X".charCodeAt(0);
  writeFileSync(resolve(fixturesDir, "signed-tampered-rsa.pdf"), tamperedRsa);

  // 3. Valid signature with an incremental update appended afterward
  const modifiedAfterRsa = appendIncrementalUpdate(signedValidRsa);
  writeFileSync(
    resolve(fixturesDir, "signed-modified-after-rsa.pdf"),
    modifiedAfterRsa,
  );

  // 4. Generate ECDSA P-256 Root CA + Leaf certificate chain
  const caKey = join(tmpDir, "ca.key");
  const caCert = join(tmpDir, "ca.crt");
  const caExt = join(tmpDir, "ca.ext");
  writeFileSync(
    caExt,
    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
  );
  execFileSync("openssl", [
    "ecparam",
    "-name",
    "prime256v1",
    "-genkey",
    "-noout",
    "-out",
    caKey,
  ]);
  execFileSync("openssl", [
    "req",
    "-x509",
    "-new",
    "-key",
    caKey,
    "-sha256",
    "-days",
    "365",
    "-out",
    caCert,
    "-subj",
    "/C=US/O=SignPDF Test CA/CN=SignPDF Root CA",
    "-addext",
    "basicConstraints=critical,CA:TRUE",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
    "-addext",
    "subjectKeyIdentifier=hash",
  ]);

  const leafKey = join(tmpDir, "leaf.key");
  const leafCsr = join(tmpDir, "leaf.csr");
  const leafCert = join(tmpDir, "leaf.crt");
  const leafExt = join(tmpDir, "leaf.ext");
  writeFileSync(
    leafExt,
    "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,nonRepudiation\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nsubjectAltName=email:alice@example.com\n",
  );
  execFileSync("openssl", [
    "ecparam",
    "-name",
    "prime256v1",
    "-genkey",
    "-noout",
    "-out",
    leafKey,
  ]);
  execFileSync("openssl", [
    "req",
    "-new",
    "-key",
    leafKey,
    "-out",
    leafCsr,
    "-subj",
    "/C=US/O=Acme Corp/CN=Alice Smith (ECDSA)",
  ]);
  execFileSync("openssl", [
    "x509",
    "-req",
    "-in",
    leafCsr,
    "-CA",
    caCert,
    "-CAkey",
    caKey,
    "-CAcreateserial",
    "-out",
    leafCert,
    "-days",
    "365",
    "-sha256",
    "-extfile",
    leafExt,
  ]);

  const ecdsaPdfInfo = buildSignablePdf({
    title: "SignPDF ECDSA Chain Verification Sample",
    bodyLine: "Signed with ECDSA P-256 leaf cert and embedded Test Root CA.",
    fieldName: "EcdsaSignature1",
    signerName: "Alice Smith",
    reason: "Contract Execution",
    location: "New York, NY",
  });

  const signedValidEcdsa = signPdfBuffer(ecdsaPdfInfo, {
    certPath: leafCert,
    keyPath: leafKey,
    chainPath: caCert,
    tmpDir,
  });
  writeFileSync(
    resolve(fixturesDir, "signed-valid-ecdsa-chain.pdf"),
    signedValidEcdsa,
  );

  console.log(`Generated signed PDF test fixtures in ${fixturesDir}`);
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixturesDir = resolve(rootDir, "tests/fixtures");

/**
 * Builds a minimal, structurally valid PDF with an accurate xref table.
 */
function buildPdf({
  version = "1.7",
  objects,
  rootRef = 1,
  infoRef = null,
}) {
  const chunks = [];
  let offset = 0;

  const push = (text) => {
    const buf = Buffer.from(text, "latin1");
    chunks.push(buf);
    offset += buf.byteLength;
  };

  push(`%PDF-${version}\n%\xE2\xE3\xCF\xD3\n`);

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

  const infoEntry = infoRef ? ` /Info ${infoRef} 0 R` : "";
  push(
    `trailer\n<< /Size ${objects.length + 1} /Root ${rootRef} 0 R${infoEntry} >>\nstartxref\n${xrefOffset}\n%%EOF\n`,
  );

  return Buffer.concat(chunks);
}

mkdirSync(fixturesDir, { recursive: true });

// 1. Minimal valid single-page PDF.
const simplePdf = buildPdf({
  objects: [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
  ],
});
writeFileSync(resolve(fixturesDir, "simple.pdf"), simplePdf);

// 2. Multi-page PDF with document Info metadata.
const multiPagePdf = buildPdf({
  objects: [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
    "<< /Title (SignPDF Test Document) /Author (SignPDF QA) /Subject (Inspection Fixture) /Creator (Fixture Builder) /Producer (SignPDF Test Suite) /CreationDate (D:20261220100000Z) /ModDate (D:20261220103000Z) >>",
  ],
  infoRef: 6,
});
writeFileSync(resolve(fixturesDir, "multipage-with-metadata.pdf"), multiPagePdf);

// 3. Valid PDF with an unsigned AcroForm signature field (/FT /Sig).
const unsignedSigPdf = buildPdf({
  objects: [
    "<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [5 0 R] >>",
    "<< /Fields [5 0 R] /SigFlags 1 >>",
    "<< /Type /Annot /Subtype /Widget /FT /Sig /T (ApplicantSignature) /Rect [72 100 280 150] /P 3 0 R /F 4 >>",
  ],
});
writeFileSync(resolve(fixturesDir, "unsigned-signature-field.pdf"), unsignedSigPdf);

// 4. Corrupted PDF (valid %PDF- header, invalid body).
writeFileSync(
  resolve(fixturesDir, "corrupted.pdf"),
  Buffer.from("%PDF-1.7\n1 0 obj\n<< /Broken [unterminated\n%%corrupted%%", "latin1"),
);

// 5. Invalid non-PDF text file & fake .pdf file.
writeFileSync(
  resolve(fixturesDir, "invalid.txt"),
  Buffer.from("This is a plain text file, not a PDF.", "utf8"),
);
writeFileSync(
  resolve(fixturesDir, "fake-header.pdf"),
  Buffer.from("NOT-A-PDF-HEADER\nhello world", "utf8"),
);

// 6. Empty file.
writeFileSync(resolve(fixturesDir, "empty.pdf"), Buffer.alloc(0));

console.log(`Generated PDF test fixtures in ${fixturesDir}`);

import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const source = resolve(rootDir, "node_modules/pdfjs-dist/build/pdf.worker.min.mjs");
const destination = resolve(rootDir, "public/pdf.worker.min.mjs");

if (!existsSync(source)) {
  console.error(`Missing PDF.js worker at ${source}. Run npm install first.`);
  process.exit(1);
}

mkdirSync(dirname(destination), { recursive: true });
copyFileSync(source, destination);
console.log("Copied PDF.js worker to public/pdf.worker.min.mjs");

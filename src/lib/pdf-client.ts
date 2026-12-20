import { PDF_WORKER_SRC } from "@/lib/constants";
import type { PdfDocumentLoader, PdfGetDocumentParams } from "@/lib/pdf-inspector";

type PdfJsBrowserModule = typeof import("pdfjs-dist");

let pdfJsModulePromise: Promise<PdfJsBrowserModule> | null = null;

async function loadBrowserPdfJs(): Promise<PdfJsBrowserModule> {
  if (typeof window === "undefined") {
    throw new Error("Browser PDF.js loader can only run in a browser environment.");
  }

  if (!pdfJsModulePromise) {
    pdfJsModulePromise = import("pdfjs-dist").then((pdfjs) => {
      pdfjs.GlobalWorkerOptions.workerSrc = PDF_WORKER_SRC;
      return pdfjs;
    });
  }

  return pdfJsModulePromise;
}

export async function getBrowserPdfLoader(): Promise<PdfDocumentLoader> {
  const pdfjs = await loadBrowserPdfJs();
  return (params: PdfGetDocumentParams) => pdfjs.getDocument(params);
}

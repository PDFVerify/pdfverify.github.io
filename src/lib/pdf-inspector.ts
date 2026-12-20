import type {
  PDFDocumentLoadingTask,
  PDFDocumentProxy,
} from "pdfjs-dist/types/src/display/api";
import { MAX_ANNOTATION_SCAN_PAGES } from "@/lib/constants";
import { extractPdfHeaderVersion } from "@/lib/pdf-validation";
import type {
  PdfInspectionError,
  PdfInspectionResult,
  PdfMetadata,
  PreliminarySignatureField,
  PreliminarySignatureReport,
} from "@/types/pdf";

export interface PdfGetDocumentParams {
  data: Uint8Array;
  password?: string;
  verbosity?: number;
  useSystemFonts?: boolean;
  isEvalSupported?: boolean;
  disableAutoFetch?: boolean;
  disableStream?: boolean;
}

export type PdfDocumentLoader = (
  params: PdfGetDocumentParams,
) => PDFDocumentLoadingTask;

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value === "object" && value !== null) {
    return value as Record<string, unknown>;
  }
  return null;
}

function asNonEmptyString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function asNullableNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function asByteRange(
  value: unknown,
): [number, number, number, number] | null {
  if (
    Array.isArray(value) &&
    value.length === 4 &&
    value.every((item) => typeof item === "number" && Number.isInteger(item) && item >= 0)
  ) {
    return [value[0], value[1], value[2], value[3]];
  }
  return null;
}

function asRect(value: unknown): [number, number, number, number] | null {
  if (
    Array.isArray(value) &&
    value.length === 4 &&
    value.every((item) => typeof item === "number" && Number.isFinite(item))
  ) {
    return [value[0], value[1], value[2], value[3]];
  }
  return null;
}

function asNullableBoolean(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

export class PdfInspectionException extends Error {
  public readonly inspectionError: PdfInspectionError;

  constructor(inspectionError: PdfInspectionError) {
    super(inspectionError.message);
    this.name = "PdfInspectionException";
    this.inspectionError = inspectionError;
  }
}

export function normalizePdfInspectionError(error: unknown): PdfInspectionError {
  if (error instanceof PdfInspectionException) {
    return error.inspectionError;
  }

  const record = asRecord(error);
  const errorName = record && typeof record.name === "string" ? record.name : "";
  const errorMessage =
    record && typeof record.message === "string" ? record.message : "";

  if (errorName === "PasswordException") {
    const isIncorrectPassword =
      record &&
      (record.code === 2 ||
        errorMessage.toLowerCase().includes("incorrect"));
    return {
      code: "PASSWORD_REQUIRED",
      message: isIncorrectPassword
        ? "Incorrect PDF password. For e-Aadhaar, try the first 4 letters of your name in CAPITALS followed by your birth year (e.g. RAVI1990)."
        : "This PDF is password-protected (common for e-Aadhaar and PAN e-cards). Enter the password to unlock and verify it locally.",
    };
  }

  if (
    errorName === "InvalidPDFException" ||
    errorName === "MissingPDFException" ||
    errorName === "FormatError" ||
    errorName === "UnexpectedResponseException"
  ) {
    return {
      code: "INVALID_PDF",
      message:
        "The PDF structure appears corrupted or invalid and could not be parsed by PDF.js.",
    };
  }

  if (errorMessage.toLowerCase().includes("worker")) {
    return {
      code: "WORKER_ERROR",
      message:
        "The local PDF inspection worker failed to initialize. Please reload the page and try again.",
    };
  }

  return {
    code: "INSPECTION_FAILED",
    message:
      "Unable to inspect this PDF document. It may be corrupted or use an unsupported structure.",
  };
}

function extractMetadataFromInfo(
  infoValue: unknown,
  fallbackVersion: string | null,
): PdfMetadata {
  const info = asRecord(infoValue);

  return {
    title: info ? asNonEmptyString(info.Title) : null,
    author: info ? asNonEmptyString(info.Author) : null,
    subject: info ? asNonEmptyString(info.Subject) : null,
    keywords: info ? asNonEmptyString(info.Keywords) : null,
    creator: info ? asNonEmptyString(info.Creator) : null,
    producer: info ? asNonEmptyString(info.Producer) : null,
    creationDate: info ? asNonEmptyString(info.CreationDate) : null,
    modificationDate: info ? asNonEmptyString(info.ModDate) : null,
    pdfFormatVersion:
      (info ? asNonEmptyString(info.PDFFormatVersion) : null) ?? fallbackVersion,
    isEncrypted: info ? info.IsEncrypted === true : false,
    isLinearized: info ? info.IsLinearized === true : false,
  };
}

function isSignatureAnnotation(annotation: Record<string, unknown>): boolean {
  const subtype = asNonEmptyString(annotation.subtype);
  const fieldType = asNonEmptyString(annotation.fieldType);
  return subtype === "Widget" && fieldType === "Sig";
}

function isSignatureFieldObject(field: Record<string, unknown>): boolean {
  const fieldType = asNonEmptyString(field.type);
  return fieldType?.toLowerCase() === "signature";
}

function toFieldLookupKey(fieldName: string, fallbackId: string): string {
  const normalized = fieldName.trim().toLowerCase();
  return normalized.length > 0 ? `name:${normalized}` : `id:${fallbackId}`;
}

async function collectPreliminarySignatureReport(
  doc: PDFDocumentProxy,
): Promise<PreliminarySignatureReport> {
  const warnings: string[] = [];
  const fieldsByKey = new Map<string, PreliminarySignatureField>();
  const pagesByFieldName = new Map<string, number>();
  const rectsByFieldName = new Map<string, [number, number, number, number]>();

  const scannedPageCount = Math.min(doc.numPages, MAX_ANNOTATION_SCAN_PAGES);
  const annotationScanTruncated = doc.numPages > MAX_ANNOTATION_SCAN_PAGES;

  if (annotationScanTruncated) {
    warnings.push(
      `Page annotation scan was limited to the first ${MAX_ANNOTATION_SCAN_PAGES} of ${doc.numPages} pages to keep browser memory usage bounded.`,
    );
  }

  // 1. Inspect structured signature dictionaries via PDF.js (no regex scanning).
  try {
    const signatures = await doc.getSignatures();
    if (Array.isArray(signatures)) {
      signatures.forEach((rawSig, index) => {
        const sig = asRecord(rawSig);
        if (!sig) {
          return;
        }
        const id = asNonEmptyString(sig.id) ?? `sig-dict-${index + 1}`;
        const fieldName = asNonEmptyString(sig.fieldName) ?? `Signature Field ${index + 1}`;
        const key = toFieldLookupKey(fieldName, id);

        fieldsByKey.set(key, {
          id,
          fieldName,
          pageNumber: null,
          hasSignatureDictionary: true,
          declaredSignerName: asNonEmptyString(sig.signerName),
          declaredReason: asNonEmptyString(sig.reason),
          declaredLocation: asNonEmptyString(sig.location),
          declaredSigningTime: asNonEmptyString(sig.signingTime),
          filter: asNonEmptyString(sig.filter),
          subFilter: asNonEmptyString(sig.subFilter),
          coversWholeDocument: asNullableBoolean(sig.coversWholeDocument),
          modificationsAfterSignature: asNullableNumber(
            sig.modificationsAfterSignature,
          ),
          byteRange: asByteRange(sig.byteRange),
          source: "signature-dictionary",
        });
      });
    }
  } catch {
    warnings.push(
      "Could not read structured signature dictionaries from this document's AcroForm catalog.",
    );
  }

  // 2. Scan page widget annotations for /FT /Sig fields (catches unsigned fields and page numbers).
  for (let pageNumber = 1; pageNumber <= scannedPageCount; pageNumber += 1) {
    let page: Awaited<ReturnType<PDFDocumentProxy["getPage"]>> | null = null;
    try {
      page = await doc.getPage(pageNumber);
      const annotations: unknown[] = await page.getAnnotations({ intent: "display" });

      annotations.forEach((rawAnnotation, index) => {
        const annotation = asRecord(rawAnnotation);
        if (!annotation || !isSignatureAnnotation(annotation)) {
          return;
        }

        const annotationId =
          asNonEmptyString(annotation.id) ?? `sig-widget-p${pageNumber}-${index + 1}`;
        const rawFieldName = asNonEmptyString(annotation.fieldName);
        const fieldName = rawFieldName ?? `Signature Field (Page ${pageNumber})`;

        const annotationRect = asRect(annotation.rect);

        if (rawFieldName) {
          const normalized = rawFieldName.toLowerCase();
          if (!pagesByFieldName.has(normalized)) {
            pagesByFieldName.set(normalized, pageNumber);
          }
          if (annotationRect && !rectsByFieldName.has(normalized)) {
            rectsByFieldName.set(normalized, annotationRect);
          }
        }

        const key = rawFieldName
          ? toFieldLookupKey(rawFieldName, annotationId)
          : `id:${annotationId}`;

        const existing = fieldsByKey.get(key);
        if (existing) {
          if (existing.pageNumber === null) {
            existing.pageNumber = pageNumber;
          }
          if (!existing.rect && annotationRect) {
            existing.rect = annotationRect;
          }
          return;
        }

        fieldsByKey.set(key, {
          id: annotationId,
          fieldName,
          pageNumber,
          hasSignatureDictionary: false,
          declaredSignerName: null,
          declaredReason: null,
          declaredLocation: null,
          declaredSigningTime: null,
          filter: null,
          subFilter: null,
          coversWholeDocument: null,
          modificationsAfterSignature: null,
          rect: annotationRect,
          source: "widget-annotation",
        });
      });
    } catch {
      warnings.push(`Could not inspect annotations on page ${pageNumber}.`);
    } finally {
      if (page) {
        page.cleanup();
      }
    }
  }

  // 3. Check AcroForm field objects in case a signature field has no visible widget annotation.
  try {
    const fieldObjects = await doc.getFieldObjects();
    if (fieldObjects instanceof Map) {
      fieldObjects.forEach((entries, mapKey) => {
        if (!Array.isArray(entries)) {
          return;
        }

        entries.forEach((rawEntry, index) => {
          const entry = asRecord(rawEntry);
          if (!entry || !isSignatureFieldObject(entry)) {
            return;
          }

          const fieldName =
            asNonEmptyString(entry.name) ?? asNonEmptyString(mapKey) ?? `Signature Field ${index + 1}`;
          const id = asNonEmptyString(entry.id) ?? `acroform-${mapKey}-${index + 1}`;
          const key = toFieldLookupKey(fieldName, id);

          const existing = fieldsByKey.get(key);
          if (existing) {
            if (existing.pageNumber === null) {
              const pageFromIndex = asNullableNumber(entry.page);
              if (pageFromIndex !== null && pageFromIndex >= 0) {
                existing.pageNumber = pageFromIndex + 1;
              }
            }
            return;
          }

          const pageFromIndex = asNullableNumber(entry.page);
          const pageNumber =
            pageFromIndex !== null && pageFromIndex >= 0
              ? pageFromIndex + 1
              : pagesByFieldName.get(fieldName.toLowerCase()) ?? null;

          fieldsByKey.set(key, {
            id,
            fieldName,
            pageNumber,
            hasSignatureDictionary: false,
            declaredSignerName: null,
            declaredReason: null,
            declaredLocation: null,
            declaredSigningTime: null,
            filter: null,
            subFilter: null,
            coversWholeDocument: null,
            modificationsAfterSignature: null,
            source: "acroform-field",
          });
        });
      });
    }
  } catch {
    warnings.push("Could not read AcroForm field metadata from this document.");
  }

  // Backfill page numbers and widget rectangles onto signature dictionaries when matched by field name.
  const fields = Array.from(fieldsByKey.values()).map((field) => {
    const normalized = field.fieldName.toLowerCase();
    const matchedPage =
      field.pageNumber ?? pagesByFieldName.get(normalized) ?? null;
    const matchedRect = field.rect ?? rectsByFieldName.get(normalized) ?? null;
    return {
      ...field,
      pageNumber: matchedPage,
      rect: matchedRect,
    };
  });

  const fieldsWithSignatureDictionaryCount = fields.filter(
    (field) => field.hasSignatureDictionary,
  ).length;

  return {
    status: "preliminary",
    cryptographicallyVerified: false,
    detectedFieldCount: fields.length,
    fieldsWithSignatureDictionaryCount,
    fields,
    scannedPageCount,
    annotationScanTruncated,
    warnings,
  };
}

export async function inspectPdfDocument(
  doc: PDFDocumentProxy,
  headerVersion: string | null = null,
): Promise<PdfInspectionResult> {
  const warnings: string[] = [];

  let metadata: PdfMetadata = {
    title: null,
    author: null,
    subject: null,
    keywords: null,
    creator: null,
    producer: null,
    creationDate: null,
    modificationDate: null,
    pdfFormatVersion: headerVersion,
    isEncrypted: false,
    isLinearized: false,
  };

  try {
    const metadataResult = await doc.getMetadata();
    metadata = extractMetadataFromInfo(metadataResult.info, headerVersion);
  } catch {
    warnings.push("Document metadata could not be read for this PDF.");
  }

  const signatures = await collectPreliminarySignatureReport(doc);
  warnings.push(...signatures.warnings);

  return {
    pageCount: doc.numPages,
    pdfVersion: metadata.pdfFormatVersion ?? headerVersion,
    metadata,
    signatures,
    warnings,
  };
}

export async function openPdfDocument(
  bytes: Uint8Array,
  loader: PdfDocumentLoader,
  password?: string,
): Promise<PDFDocumentProxy> {
  // Always pass a copy so PDF.js worker transfer never mutates or detaches the caller's bytes.
  const dataCopy = bytes.slice();
  const loadingTask = loader({
    data: dataCopy,
    ...(password !== undefined ? { password } : {}),
    verbosity: 0,
    useSystemFonts: true,
    isEvalSupported: false,
  });

  try {
    return await loadingTask.promise;
  } catch (error) {
    await loadingTask.destroy().catch(() => {
      // Ignore cleanup errors when parsing already failed.
    });
    throw new PdfInspectionException(normalizePdfInspectionError(error));
  }
}

export async function destroyPdfDocument(
  doc: PDFDocumentProxy | null,
): Promise<void> {
  if (!doc) {
    return;
  }

  try {
    await doc.loadingTask.destroy();
  } catch {
    // Ignore teardown errors when releasing a closed or replaced document.
  }
}

export async function inspectPdfBytes(
  bytes: Uint8Array,
  loader: PdfDocumentLoader,
): Promise<PdfInspectionResult> {
  const headerVersion = extractPdfHeaderVersion(bytes);
  const doc = await openPdfDocument(bytes, loader);

  try {
    return await inspectPdfDocument(doc, headerVersion);
  } finally {
    await destroyPdfDocument(doc);
  }
}

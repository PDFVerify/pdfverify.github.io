import type { DocumentSignatureVerificationReport } from "@/types/signature";

export type PdfValidationErrorCode =
  | "EMPTY_FILE"
  | "FILE_TOO_LARGE"
  | "INVALID_FILE_TYPE"
  | "INVALID_PDF_HEADER"
  | "READ_ERROR";

export interface PdfValidationError {
  code: PdfValidationErrorCode;
  message: string;
}

export type PdfValidationResult =
  | {
      valid: true;
      bytes: Uint8Array;
      pdfVersion: string | null;
    }
  | {
      valid: false;
      error: PdfValidationError;
    };

export interface PdfMetadata {
  title: string | null;
  author: string | null;
  subject: string | null;
  keywords: string | null;
  creator: string | null;
  producer: string | null;
  creationDate: string | null;
  modificationDate: string | null;
  pdfFormatVersion: string | null;
  isEncrypted: boolean;
  isLinearized: boolean;
}

export interface PreliminarySignatureField {
  id: string;
  fieldName: string;
  pageNumber: number | null;
  hasSignatureDictionary: boolean;
  declaredSignerName: string | null;
  declaredReason: string | null;
  declaredLocation: string | null;
  declaredSigningTime: string | null;
  filter: string | null;
  subFilter: string | null;
  coversWholeDocument: boolean | null;
  modificationsAfterSignature: number | null;
  byteRange?: [number, number, number, number] | null;
  rect?: [number, number, number, number] | null;
  source: "signature-dictionary" | "widget-annotation" | "acroform-field";
}

export interface PreliminarySignatureReport {
  status: "preliminary";
  cryptographicallyVerified: false;
  detectedFieldCount: number;
  fieldsWithSignatureDictionaryCount: number;
  fields: PreliminarySignatureField[];
  scannedPageCount: number;
  annotationScanTruncated: boolean;
  warnings: string[];
}

export interface PdfInspectionResult {
  pageCount: number;
  pdfVersion: string | null;
  metadata: PdfMetadata;
  signatures: PreliminarySignatureReport;
  warnings: string[];
}

export type PdfInspectionErrorCode =
  | "PASSWORD_REQUIRED"
  | "INVALID_PDF"
  | "WORKER_ERROR"
  | "INSPECTION_FAILED";

export interface PdfInspectionError {
  code: PdfInspectionErrorCode;
  message: string;
}

export interface SelectedPdfState {
  file: File;
  fileName: string;
  fileSize: number;
  objectUrl: string;
  inspection: PdfInspectionResult;
  verification: DocumentSignatureVerificationReport | null;
}

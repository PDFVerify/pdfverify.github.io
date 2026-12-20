import {
  MAX_FILE_SIZE_BYTES,
  MAX_FILE_SIZE_MB,
  PDF_HEADER_BYTES,
  PDF_HEADER_SCAN_BYTES,
} from "@/lib/constants";
import type { PdfValidationError, PdfValidationResult } from "@/types/pdf";

export interface FileLikeMetadata {
  name: string;
  size: number;
  type: string;
}

export function isPdfFileCandidate(file: FileLikeMetadata): boolean {
  const normalizedType = file.type.trim().toLowerCase();
  const normalizedName = file.name.trim().toLowerCase();

  if (normalizedType === "application/pdf") {
    return true;
  }

  // Some browsers/OS file pickers leave MIME type blank for valid .pdf files.
  if (normalizedType === "" && normalizedName.endsWith(".pdf")) {
    return true;
  }

  return false;
}

export function hasValidPdfHeader(bytes: Uint8Array): boolean {
  if (bytes.byteLength < PDF_HEADER_BYTES.length) {
    return false;
  }

  for (let i = 0; i < PDF_HEADER_BYTES.length; i += 1) {
    if (bytes[i] !== PDF_HEADER_BYTES[i]) {
      return false;
    }
  }

  return true;
}

export function extractPdfHeaderVersion(bytes: Uint8Array): string | null {
  if (!hasValidPdfHeader(bytes)) {
    return null;
  }

  const sliceLength = Math.min(bytes.byteLength, PDF_HEADER_SCAN_BYTES);
  let header = "";
  for (let i = 0; i < sliceLength; i += 1) {
    const code = bytes[i];
    if (code === 0x0a || code === 0x0d) {
      break;
    }
    header += String.fromCharCode(code);
  }

  const match = /^%PDF-(\d+\.\d+)/.exec(header);
  return match ? match[1] : null;
}

export function validatePdfFileMetadata(
  file: FileLikeMetadata,
): PdfValidationError | null {
  if (file.size <= 0) {
    return {
      code: "EMPTY_FILE",
      message: "The selected file is empty (0 bytes). Please choose a valid PDF document.",
    };
  }

  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      code: "FILE_TOO_LARGE",
      message: `The selected file exceeds the ${MAX_FILE_SIZE_MB} MB limit. Please choose a smaller PDF document.`,
    };
  }

  if (!isPdfFileCandidate(file)) {
    return {
      code: "INVALID_FILE_TYPE",
      message: "Only PDF files (.pdf) are supported. Please select a valid PDF document.",
    };
  }

  return null;
}

export function validatePdfBytes(bytes: Uint8Array): PdfValidationResult {
  if (bytes.byteLength === 0) {
    return {
      valid: false,
      error: {
        code: "EMPTY_FILE",
        message: "The selected file is empty (0 bytes). Please choose a valid PDF document.",
      },
    };
  }

  if (bytes.byteLength > MAX_FILE_SIZE_BYTES) {
    return {
      valid: false,
      error: {
        code: "FILE_TOO_LARGE",
        message: `The selected file exceeds the ${MAX_FILE_SIZE_MB} MB limit. Please choose a smaller PDF document.`,
      },
    };
  }

  if (!hasValidPdfHeader(bytes)) {
    return {
      valid: false,
      error: {
        code: "INVALID_PDF_HEADER",
        message:
          "This file does not start with a valid PDF header (%PDF-). It may not be a real PDF or it could be corrupted.",
      },
    };
  }

  return {
    valid: true,
    bytes,
    pdfVersion: extractPdfHeaderVersion(bytes),
  };
}

export async function validatePdfFile(file: File): Promise<PdfValidationResult> {
  const metadataError = validatePdfFileMetadata(file);
  if (metadataError) {
    return { valid: false, error: metadataError };
  }

  let buffer: ArrayBuffer;
  try {
    buffer = await file.arrayBuffer();
  } catch {
    return {
      valid: false,
      error: {
        code: "READ_ERROR",
        message: "Unable to read the selected file in your browser. Please try again.",
      },
    };
  }

  return validatePdfBytes(new Uint8Array(buffer));
}

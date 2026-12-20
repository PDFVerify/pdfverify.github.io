export type SigningAlgorithm = "ECDSA-P256" | "RSA-2048";

export type SignatureAppearanceMode = "draw" | "type";

export interface SignaturePlacement {
  pageNumber: number;
  /** Lower-left X coordinate in PDF points (1/72 inch). */
  x: number;
  /** Lower-left Y coordinate in PDF points (1/72 inch). */
  y: number;
  /** Width in PDF points. */
  width: number;
  /** Height in PDF points. */
  height: number;
}

export interface SignPdfOptions {
  signerName: string;
  organization?: string;
  email?: string;
  reason?: string;
  location?: string;
  algorithm: SigningAlgorithm;
  placement: SignaturePlacement;
  /** Optional hint from PDF.js page.ref?.num to locate the page dictionary directly. */
  pageRefNum?: number | null;
  /** Optional JPEG bytes rendered by browser canvas for crisp visual signature appearance. */
  appearanceJpegBytes?: Uint8Array;
  appearanceImageWidth?: number;
  appearanceImageHeight?: number;
  /** Signing time override (defaults to current time). */
  signingTime?: Date;
}

export interface SignPdfResult {
  signedBytes: Uint8Array;
  suggestedFileName: string;
  certificateFingerprint: string;
  certificatePem: string;
  certificateSubject: string;
  algorithm: SigningAlgorithm;
  signingTime: string;
  byteRange: [number, number, number, number];
  fieldName: string;
}

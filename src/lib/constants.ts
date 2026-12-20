export const MAX_FILE_SIZE_MB = 20;
export const MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024;

export const PDF_HEADER_BYTES = [0x25, 0x50, 0x44, 0x46, 0x2d] as const; // "%PDF-"
export const PDF_HEADER_SCAN_BYTES = 16;

export const MAX_ANNOTATION_SCAN_PAGES = 200;

export const MIN_ZOOM = 0.5;
export const MAX_ZOOM = 2.5;
export const ZOOM_STEP = 0.25;
export const DEFAULT_ZOOM = 1.0;

export const PDF_WORKER_SRC = "/pdf.worker.min.mjs";

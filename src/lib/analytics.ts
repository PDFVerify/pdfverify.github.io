export type DownloadType =
  | "display_copy"
  | "original"
  | "validation_report"
  | "signed_copy";

export type ValidationOutcome =
  | "valid"
  | "modified"
  | "invalid"
  | "unsupported"
  | "error"
  | "unsigned";

export type ValidationFailureReason =
  | "none"
  | "bad_byterange"
  | "digest_mismatch"
  | "invalid_cms_signature"
  | "invalid_chain"
  | "unsupported_subfilter"
  | "unsupported_algorithm"
  | "missing_cert"
  | "malformed_cms"
  | "modified_after_signing"
  | "webcrypto_unavailable";

type AnalyticsEvent =
  | {
      event: "pdf_uploaded";
      page_count: number;
      has_signatures: boolean;
      is_password_protected: boolean;
    }
  | {
      event: "pdf_validated";
      validation_status: ValidationOutcome;
      signed_field_count: number;
      failure_reason: ValidationFailureReason;
      digest_algorithm: string;
      signature_algorithm: string;
      sub_filter: string;
    }
  | {
      event: "pdf_downloaded";
      download_type: DownloadType;
      quality?: string;
      page_size?: string;
    };

declare global {
  interface Window {
    dataLayer?: Record<string, unknown>[];
  }
}

/**
 * Sends anonymous usage events to Google Tag Manager's `dataLayer`.
 * Privacy invariant: NEVER include filenames, PDF contents, passwords,
 * signer names, certificate fingerprints, or any personal data.
 */
export function trackEvent(payload: AnalyticsEvent): void {
  if (typeof window === "undefined") {
    return;
  }
  window.dataLayer = window.dataLayer || [];
  window.dataLayer.push(payload);
}

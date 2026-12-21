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
    dataLayer?: unknown[];
    gtag?: (...args: unknown[]) => void;
  }
}

/**
 * Sends anonymous usage events directly to Google Analytics 4 (G-XVH072K6FE).
 * Privacy invariant: NEVER include filenames, PDF contents, passwords,
 * signer names, certificate fingerprints, or any personal data.
 */
export function trackEvent(payload: AnalyticsEvent): void {
  if (typeof window === "undefined") {
    return;
  }
  const { event, ...params } = payload;
  window.dataLayer = window.dataLayer || [];
  if (typeof window.gtag !== "function") {
    window.gtag = function () {
      // eslint-disable-next-line prefer-rest-params
      window.dataLayer?.push(arguments);
    };
  }
  window.gtag("event", event, params);
}

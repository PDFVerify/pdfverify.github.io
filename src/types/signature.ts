export type SignatureVerificationStatus =
  | "valid"
  | "valid-modified"
  | "invalid"
  | "unsupported"
  | "error";

export type DigestCheckStatus =
  | "match"
  | "mismatch"
  | "missing"
  | "unsupported"
  | "error";

export type CryptoSignatureCheckStatus =
  | "valid"
  | "invalid"
  | "missing-cert"
  | "unsupported"
  | "error";

export type CertificateValidityStatus =
  | "valid"
  | "expired"
  | "not-yet-valid"
  | "unknown";

export type CertificateTrustStatus =
  | "trusted-local"
  | "self-signed"
  | "chain-valid-untrusted-root"
  | "chain-invalid"
  | "chain-incomplete"
  | "missing";

export interface DistinguishedName {
  commonName: string | null;
  organization: string | null;
  organizationalUnit: string | null;
  country: string | null;
  state: string | null;
  locality: string | null;
  email: string | null;
  formatted: string;
}

export interface ParsedCertificateInfo {
  version: number;
  serialNumberHex: string;
  subject: DistinguishedName;
  issuer: DistinguishedName;
  notBefore: string | null;
  notAfter: string | null;
  validityStatus: CertificateValidityStatus;
  validAtSigningTime: CertificateValidityStatus | null;
  sha256Fingerprint: string;
  signatureAlgorithm: string;
  signatureAlgorithmOid: string;
  publicKeyAlgorithm: string;
  publicKeyDetails: string | null;
  isSelfSigned: boolean;
  isCa: boolean | null;
  keyUsages: string[];
  subjectAltNames: string[];
}

export interface CertificateChainLink {
  subject: string;
  issuer: string;
  serialNumberHex: string;
  sha256Fingerprint: string;
  isSelfSigned: boolean;
  isCa: boolean | null;
  signatureValid: boolean | null;
  validityStatus: CertificateValidityStatus;
  /** Base64-encoded raw DER bytes so the user can export (.pem) or trust locally. */
  certDerBase64?: string;
}

export interface ByteRangeCheckResult {
  valid: boolean;
  byteRange: [number, number, number, number] | null;
  signedBytesLength: number;
  coversWholeDocument: boolean | null;
  modificationsAfterSignature: number | null;
  trailingPaddingValid: boolean | null;
  issues: string[];
}

export interface TimestampTokenInfo {
  present: boolean;
  note: string;
}

export interface VerifiedSignatureResult {
  fieldId: string;
  fieldName: string;
  pageNumber: number | null;
  rect?: [number, number, number, number] | null;
  declaredSignerName?: string | null;
  indiaCcaIssuer?: string | null;
  status: SignatureVerificationStatus;
  summary: string;
  subFilter: string | null;
  filter: string | null;
  digestAlgorithm: string | null;
  digestAlgorithmOid: string | null;
  signatureAlgorithm: string | null;
  signatureAlgorithmOid: string | null;
  hasSignedAttributes: boolean;
  digestCheck: {
    status: DigestCheckStatus;
    computedHex: string | null;
    expectedHex: string | null;
    detail: string;
  };
  cryptoCheck: {
    status: CryptoSignatureCheckStatus;
    detail: string;
  };
  byteRangeCheck: ByteRangeCheckResult;
  signingTime: {
    declared: string | null;
    cmsSigningTime: string | null;
    timestampToken: TimestampTokenInfo;
  };
  signerCertificate: ParsedCertificateInfo | null;
  certificateChain: {
    status: CertificateTrustStatus;
    detail: string;
    embeddedCount: number;
    links: CertificateChainLink[];
  };
  weakAlgorithmWarnings: string[];
  warnings: string[];
  errors: string[];
}

export interface DocumentSignatureVerificationReport {
  verifiedAt: string;
  totalSignedFields: number;
  validCount: number;
  validModifiedCount: number;
  invalidCount: number;
  unsupportedCount: number;
  errorCount: number;
  results: VerifiedSignatureResult[];
}

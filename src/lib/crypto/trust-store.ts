import { parseAsn1 } from "@/lib/crypto/asn1";
import { derToPem } from "@/lib/crypto/der-encoder";
import {
  parseX509Certificate,
  type ParsedX509Certificate,
} from "@/lib/crypto/x509";

export interface CertificateTrustFlags {
  trustedRoot: boolean;
  signingDocuments: boolean;
  certifiedDocuments: boolean;
}

export interface TrustedCertificateEntry {
  sha256Fingerprint: string;
  commonName: string;
  subjectFormatted: string;
  issuerFormatted: string;
  notAfter: string | null;
  certDerBase64: string;
  addedAt: string;
  trustFlags?: CertificateTrustFlags;
}

const STORAGE_KEY = "signpdf.localTrustStore.v1";

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function certBase64ToPem(certDerBase64: string): string {
  return derToPem(base64ToBytes(certDerBase64), "CERTIFICATE");
}

/**
 * Extracts one or more X.509 DER certificate payloads from either a PEM bundle
 * (`.pem` / `.crt` / `.cer`) or a raw DER binary file.
 */
export function extractCertificatesFromInput(rawBytes: Uint8Array): Uint8Array[] {
  const text = new TextDecoder("latin1").decode(rawBytes);
  const pemMatches = [
    ...text.matchAll(
      /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g,
    ),
  ];

  if (pemMatches.length > 0) {
    return pemMatches.map((match) => {
      const cleaned = match[1].replace(/\s+/g, "");
      return base64ToBytes(cleaned);
    });
  }

  // Treat as raw DER certificate bytes.
  const node = parseAsn1(rawBytes, 0, rawBytes.length);
  return [rawBytes.slice(node.start, node.end)];
}

export async function parseCertificateBytesList(
  rawBytes: Uint8Array,
  now: Date = new Date(),
): Promise<TrustedCertificateEntry[]> {
  const derList = extractCertificatesFromInput(rawBytes);
  const entries: TrustedCertificateEntry[] = [];

  for (const der of derList) {
    const node = parseAsn1(der, 0, der.length);
    const parsed = await parseX509Certificate(node, now);
    entries.push({
      sha256Fingerprint: parsed.info.sha256Fingerprint,
      commonName:
        parsed.info.subject.commonName ??
        parsed.info.subject.organization ??
        (parsed.info.subject.formatted || "Unnamed Certificate"),
      subjectFormatted: parsed.info.subject.formatted || "Unknown Subject",
      issuerFormatted: parsed.info.issuer.formatted || "Unknown Issuer",
      notAfter: parsed.info.notAfter,
      certDerBase64: bytesToBase64(parsed.rawDer),
      addedAt: now.toISOString(),
    });
  }

  return entries;
}

export async function parseTrustedStoreEntries(
  entries: TrustedCertificateEntry[],
  now: Date = new Date(),
): Promise<ParsedX509Certificate[]> {
  const parsed: ParsedX509Certificate[] = [];
  for (const entry of entries) {
    // Respect explicit "Use this certificate as a trusted root" toggle.
    if (entry.trustFlags && entry.trustFlags.trustedRoot === false) {
      continue;
    }
    try {
      const der = base64ToBytes(entry.certDerBase64);
      const node = parseAsn1(der, 0, der.length);
      const cert = await parseX509Certificate(node, now);
      parsed.push(cert);
    } catch {
      // Skip corrupted entries rather than failing verification.
    }
  }
  return parsed;
}

export function loadLocalTrustStore(): TrustedCertificateEntry[] {
  if (typeof window === "undefined") {
    return [];
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return [];
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (item): item is TrustedCertificateEntry =>
        typeof item === "object" &&
        item !== null &&
        typeof item.sha256Fingerprint === "string" &&
        typeof item.certDerBase64 === "string",
    );
  } catch {
    return [];
  }
}

export function saveLocalTrustStore(entries: TrustedCertificateEntry[]): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(entries));
  } catch {
    // Ignore storage quota / privacy mode errors.
  }
}

export function mergeTrustedCertificates(
  existing: TrustedCertificateEntry[],
  incoming: TrustedCertificateEntry[],
): TrustedCertificateEntry[] {
  const byFingerprint = new Map<string, TrustedCertificateEntry>();
  for (const entry of existing) {
    byFingerprint.set(entry.sha256Fingerprint, entry);
  }
  for (const entry of incoming) {
    byFingerprint.set(entry.sha256Fingerprint, {
      ...byFingerprint.get(entry.sha256Fingerprint),
      ...entry,
    });
  }
  return Array.from(byFingerprint.values());
}

import type { VerifiedSignatureResult } from "@/types/signature";

export const CCA_INDIA_ROOT_URL = "https://cca.gov.in/";

/**
 * Known Controller of Certifying Authorities (CCA) India root and licensed
 * certifying authority markers found in Indian government PDFs (e-Aadhaar,
 * Tamil Nadu & other state e-District certificates, DigiLocker, PAN e-cards).
 *
 * NOTE: Name matching is strictly informational — cryptographic verification
 * ALWAYS requires the real X.509 certificate in the PDF chain or local Trust Store.
 */
const INDIA_CCA_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: "CCA India 2022", pattern: /CCA\s*India\s*2022/i },
  { label: "CCA India 2015", pattern: /CCA\s*India\s*2015/i },
  { label: "CCA India 2014", pattern: /CCA\s*India\s*2014/i },
  { label: "CCA India 2011", pattern: /CCA\s*India\s*2011/i },
  { label: "CCA India", pattern: /CCA\s*India|Controller of Certifying Authorities/i },
  { label: "UIDAI (e-Aadhaar)", pattern: /UIDAI|Unique Identification Authority/i },
  { label: "e-Mudhra CA", pattern: /e-?Mudhra/i },
  { label: "CDAC eSign CA", pattern: /C-?DAC/i },
  { label: "NSDL / Protean CA", pattern: /NSDL|Protean/i },
  { label: "Sify CA", pattern: /Sify|SafeScrypt/i },
  { label: "Capricorn CA", pattern: /Capricorn/i },
  { label: "Verasys CA", pattern: /Verasys/i },
  { label: "IDSign CA", pattern: /IDSign/i },
  { label: "NIC CA", pattern: /National Informatics Centre|\bNIC\b/i },
  { label: "DigiLocker", pattern: /DigiLocker|NeGD/i },
  { label: "TN e-District / TNeGA", pattern: /TNeGA|Tamil\s*Nadu|e-?District/i },
];

export function detectIndiaCcaIssuer(
  result: Pick<VerifiedSignatureResult, "signerCertificate" | "certificateChain">,
): string | null {
  const candidates: string[] = [];

  if (result.signerCertificate) {
    candidates.push(result.signerCertificate.issuer.formatted);
    candidates.push(result.signerCertificate.subject.formatted);
  }
  for (const link of result.certificateChain.links) {
    candidates.push(link.subject, link.issuer);
  }

  for (const text of candidates) {
    if (!text) {
      continue;
    }
    for (const entry of INDIA_CCA_PATTERNS) {
      if (entry.pattern.test(text)) {
        return entry.label;
      }
    }
  }

  return null;
}

export const SUPPORTED_INDIA_DOCUMENTS = [
  "e-Aadhaar (UIDAI)",
  "e-District (TN & all states)",
  "DigiLocker documents",
  "PAN e-cards (NSDL/UTIITSL)",
] as const;

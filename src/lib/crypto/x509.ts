import {
  type Asn1Node,
  bytesEqual,
  bytesToColonHex,
  bytesToHex,
  decodeAsn1String,
  decodeAsn1Time,
  decodeBoolean,
  decodeIntegerHex,
  decodeIntegerNumber,
  decodeOid,
  getBitStringBytes,
  getOctetStringBytes,
  getRawBytes,
  isContextTag,
  isSequence,
  isSet,
  parseAsn1,
} from "@/lib/crypto/asn1";
import {
  OIDS,
  oidToDisplayName,
  oidToDnShortLabel,
  oidToWebCryptoHash,
  type WebCryptoHashName,
} from "@/lib/crypto/oids";
import type {
  CertificateChainLink,
  CertificateTrustStatus,
  CertificateValidityStatus,
  DistinguishedName,
  ParsedCertificateInfo,
} from "@/types/signature";

export interface AlgorithmIdentifier {
  oid: string;
  params: Asn1Node | null;
}

export interface ParsedX509Certificate {
  rawDer: Uint8Array;
  tbsBytes: Uint8Array;
  signatureAlgorithm: AlgorithmIdentifier;
  signatureBytes: Uint8Array;
  spkiBytes: Uint8Array;
  spkiAlgorithm: AlgorithmIdentifier;
  rawIssuerDer: Uint8Array;
  rawSubjectDer: Uint8Array;
  serialNumberHex: string;
  notBeforeDate: Date | null;
  notAfterDate: Date | null;
  subjectKeyIdentifierHex: string | null;
  authorityKeyIdentifierHex: string | null;
  info: ParsedCertificateInfo;
}

const KEY_USAGE_NAMES = [
  "Digital Signature",
  "Non-Repudiation",
  "Key Encipherment",
  "Data Encipherment",
  "Key Agreement",
  "Certificate Signing",
  "CRL Signing",
  "Encipher Only",
  "Decipher Only",
] as const;

export function parseAlgorithmIdentifier(node: Asn1Node): AlgorithmIdentifier {
  if (!isSequence(node) || node.children.length < 1) {
    throw new Error("Invalid AlgorithmIdentifier sequence.");
  }
  const oid = decodeOid(node.children[0]);
  const params = node.children.length >= 2 ? node.children[1] : null;
  return { oid, params };
}

export function parseDistinguishedName(node: Asn1Node): DistinguishedName {
  const dn: DistinguishedName = {
    commonName: null,
    organization: null,
    organizationalUnit: null,
    country: null,
    state: null,
    locality: null,
    email: null,
    formatted: "",
  };

  if (!isSequence(node)) {
    return dn;
  }

  const parts: string[] = [];
  for (const rdn of node.children) {
    if (!isSet(rdn)) {
      continue;
    }
    for (const atv of rdn.children) {
      if (!isSequence(atv) || atv.children.length < 2) {
        continue;
      }
      let oid = "";
      try {
        oid = decodeOid(atv.children[0]);
      } catch {
        continue;
      }
      const value = decodeAsn1String(atv.children[1]).trim();
      if (!value) {
        continue;
      }
      parts.push(`${oidToDnShortLabel(oid)}=${value}`);

      switch (oid) {
        case OIDS.commonName:
          dn.commonName ??= value;
          break;
        case OIDS.organizationName:
          dn.organization ??= value;
          break;
        case OIDS.organizationalUnitName:
          dn.organizationalUnit ??= value;
          break;
        case OIDS.countryName:
          dn.country ??= value;
          break;
        case OIDS.stateOrProvinceName:
          dn.state ??= value;
          break;
        case OIDS.localityName:
          dn.locality ??= value;
          break;
        case OIDS.emailAddress:
          dn.email ??= value;
          break;
        default:
          break;
      }
    }
  }

  dn.formatted = parts.join(", ");
  return dn;
}

export function evaluateValidityAt(
  notBefore: Date | null,
  notAfter: Date | null,
  referenceDate: Date,
): CertificateValidityStatus {
  if (!notBefore || !notAfter) {
    return "unknown";
  }
  const t = referenceDate.getTime();
  if (t < notBefore.getTime()) {
    return "not-yet-valid";
  }
  if (t > notAfter.getTime()) {
    return "expired";
  }
  return "valid";
}

function describePublicKey(
  spkiAlg: AlgorithmIdentifier,
  spkiNode: Asn1Node,
): string | null {
  if (spkiAlg.oid === OIDS.rsaEncryption || spkiAlg.oid === OIDS.idRsassaPss) {
    // Attempt to derive RSA modulus bit length from SubjectPublicKey BIT STRING.
    try {
      const bitStr = spkiNode.children[1];
      if (bitStr) {
        const keyBytes = getBitStringBytes(bitStr);
        const rsaSeq = parseAsn1(keyBytes);
        if (isSequence(rsaSeq) && rsaSeq.children.length >= 1) {
          const modNode = rsaSeq.children[0];
          const modBytes = modNode.source.subarray(
            modNode.valueStart,
            modNode.valueEnd,
          );
          let start = 0;
          while (start < modBytes.length && modBytes[start] === 0x00) {
            start += 1;
          }
          const bitLen = (modBytes.length - start) * 8;
          if (bitLen > 0) {
            return `${bitLen}-bit`;
          }
        }
      }
    } catch {
      return null;
    }
    return null;
  }

  if (spkiAlg.oid === OIDS.idEcPublicKey && spkiAlg.params) {
    try {
      const curveOid = decodeOid(spkiAlg.params);
      return oidToDisplayName(curveOid);
    } catch {
      return null;
    }
  }

  return null;
}

function parseKeyUsage(extValueBytes: Uint8Array): string[] {
  try {
    const bitStr = parseAsn1(extValueBytes);
    if (bitStr.tagClass !== 0 || bitStr.tagNumber !== 3) {
      return [];
    }
    const raw = getBitStringBytes(bitStr);
    const usages: string[] = [];
    for (let bitIndex = 0; bitIndex < KEY_USAGE_NAMES.length; bitIndex += 1) {
      const byteIndex = Math.floor(bitIndex / 8);
      if (byteIndex >= raw.length) {
        break;
      }
      const mask = 0x80 >> (bitIndex % 8);
      if ((raw[byteIndex] & mask) !== 0) {
        usages.push(KEY_USAGE_NAMES[bitIndex]);
      }
    }
    return usages;
  } catch {
    return [];
  }
}

function parseBasicConstraintsIsCa(extValueBytes: Uint8Array): boolean | null {
  try {
    const seq = parseAsn1(extValueBytes);
    if (!isSequence(seq)) {
      return null;
    }
    if (seq.children.length === 0) {
      return false;
    }
    const first = seq.children[0];
    if (first.tagClass === 0 && first.tagNumber === 1) {
      return decodeBoolean(first);
    }
    return false;
  } catch {
    return null;
  }
}

function parseSubjectAltNames(extValueBytes: Uint8Array): string[] {
  try {
    const seq = parseAsn1(extValueBytes);
    if (!isSequence(seq)) {
      return [];
    }
    const names: string[] = [];
    for (const child of seq.children) {
      if (child.tagClass === 2 && child.tagNumber === 1) {
        // rfc822Name (email)
        names.push(decodeAsn1String(child));
      } else if (child.tagClass === 2 && child.tagNumber === 2) {
        // dNSName
        names.push(decodeAsn1String(child));
      } else if (child.tagClass === 2 && child.tagNumber === 6) {
        // uniformResourceIdentifier
        names.push(decodeAsn1String(child));
      }
    }
    return names;
  } catch {
    return [];
  }
}

function parseSki(extValueBytes: Uint8Array): string | null {
  try {
    const node = parseAsn1(extValueBytes);
    const bytes = getOctetStringBytes(node);
    return bytesToHex(bytes).toUpperCase();
  } catch {
    return null;
  }
}

function parseAki(extValueBytes: Uint8Array): string | null {
  try {
    const seq = parseAsn1(extValueBytes);
    if (!isSequence(seq)) {
      return null;
    }
    for (const child of seq.children) {
      if (isContextTag(child, 0)) {
        const bytes = child.source.subarray(child.valueStart, child.valueEnd);
        return bytesToHex(bytes).toUpperCase();
      }
    }
    return null;
  } catch {
    return null;
  }
}

function ensureArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function sha256Digest(bytes: Uint8Array): Promise<Uint8Array> {
  const buffer = await globalThis.crypto.subtle.digest(
    "SHA-256",
    ensureArrayBuffer(bytes),
  );
  return new Uint8Array(buffer);
}

export async function parseX509Certificate(
  certNode: Asn1Node,
  now: Date = new Date(),
  signingTime: Date | null = null,
): Promise<ParsedX509Certificate> {
  if (!isSequence(certNode) || certNode.children.length < 3) {
    throw new Error("Invalid X.509 Certificate structure.");
  }

  const rawDer = getRawBytes(certNode);
  const tbsNode = certNode.children[0];
  const sigAlgNode = certNode.children[1];
  const sigValueNode = certNode.children[2];

  if (!isSequence(tbsNode)) {
    throw new Error("Invalid X.509 TBSCertificate structure.");
  }

  const tbsBytes = getRawBytes(tbsNode);
  const signatureAlgorithm = parseAlgorithmIdentifier(sigAlgNode);
  const signatureBytes = getBitStringBytes(sigValueNode);

  let idx = 0;
  let version = 1;
  if (isContextTag(tbsNode.children[idx], 0)) {
    const verNode = tbsNode.children[idx].children[0];
    if (verNode) {
      version = decodeIntegerNumber(verNode) + 1;
    }
    idx += 1;
  }

  const serialNode = tbsNode.children[idx];
  idx += 1;
  // signature algorithm inside TBS
  idx += 1;
  const issuerNode = tbsNode.children[idx];
  idx += 1;
  const validityNode = tbsNode.children[idx];
  idx += 1;
  const subjectNode = tbsNode.children[idx];
  idx += 1;
  const spkiNode = tbsNode.children[idx];
  idx += 1;

  if (!serialNode || !issuerNode || !validityNode || !subjectNode || !spkiNode) {
    throw new Error("Truncated X.509 TBSCertificate fields.");
  }

  const serialNumberHex = decodeIntegerHex(serialNode);
  const rawIssuerDer = getRawBytes(issuerNode);
  const rawSubjectDer = getRawBytes(subjectNode);
  const issuer = parseDistinguishedName(issuerNode);
  const subject = parseDistinguishedName(subjectNode);

  const notBeforeDate =
    validityNode.children[0] ? decodeAsn1Time(validityNode.children[0]) : null;
  const notAfterDate =
    validityNode.children[1] ? decodeAsn1Time(validityNode.children[1]) : null;

  const spkiBytes = getRawBytes(spkiNode);
  const spkiAlgorithm = parseAlgorithmIdentifier(spkiNode.children[0]);

  let isCa: boolean | null = null;
  let keyUsages: string[] = [];
  let subjectAltNames: string[] = [];
  let subjectKeyIdentifierHex: string | null = null;
  let authorityKeyIdentifierHex: string | null = null;

  for (let i = idx; i < tbsNode.children.length; i += 1) {
    const child = tbsNode.children[i];
    if (isContextTag(child, 3) && child.children[0] && isSequence(child.children[0])) {
      for (const ext of child.children[0].children) {
        if (!isSequence(ext) || ext.children.length < 2) {
          continue;
        }
        const extOid = decodeOid(ext.children[0]);
        const valueNode = ext.children[ext.children.length - 1];
        if (valueNode.tagClass !== 0 || valueNode.tagNumber !== 4) {
          continue;
        }
        const extVal = getOctetStringBytes(valueNode);

        switch (extOid) {
          case OIDS.keyUsage:
            keyUsages = parseKeyUsage(extVal);
            break;
          case OIDS.basicConstraints:
            isCa = parseBasicConstraintsIsCa(extVal);
            break;
          case OIDS.subjectAltName:
            subjectAltNames = parseSubjectAltNames(extVal);
            break;
          case OIDS.subjectKeyIdentifier:
            subjectKeyIdentifierHex = parseSki(extVal);
            break;
          case OIDS.authorityKeyIdentifier:
            authorityKeyIdentifierHex = parseAki(extVal);
            break;
          default:
            break;
        }
      }
    }
  }

  const fingerprintBytes = await sha256Digest(rawDer);
  const sha256Fingerprint = bytesToColonHex(fingerprintBytes);
  const isSelfSigned = bytesEqual(rawIssuerDer, rawSubjectDer);

  const info: ParsedCertificateInfo = {
    version,
    serialNumberHex,
    subject,
    issuer,
    notBefore: notBeforeDate ? notBeforeDate.toISOString() : null,
    notAfter: notAfterDate ? notAfterDate.toISOString() : null,
    validityStatus: evaluateValidityAt(notBeforeDate, notAfterDate, now),
    validAtSigningTime: signingTime
      ? evaluateValidityAt(notBeforeDate, notAfterDate, signingTime)
      : null,
    sha256Fingerprint,
    signatureAlgorithm: oidToDisplayName(signatureAlgorithm.oid),
    signatureAlgorithmOid: signatureAlgorithm.oid,
    publicKeyAlgorithm: oidToDisplayName(spkiAlgorithm.oid),
    publicKeyDetails: describePublicKey(spkiAlgorithm, spkiNode),
    isSelfSigned,
    isCa,
    keyUsages,
    subjectAltNames,
  };

  return {
    rawDer,
    tbsBytes,
    signatureAlgorithm,
    signatureBytes,
    spkiBytes,
    spkiAlgorithm,
    rawIssuerDer,
    rawSubjectDer,
    serialNumberHex,
    notBeforeDate,
    notAfterDate,
    subjectKeyIdentifierHex,
    authorityKeyIdentifierHex,
    info,
  };
}

function getEcCurveInfo(spkiAlg: AlgorithmIdentifier): {
  namedCurve: "P-256" | "P-384" | "P-521";
  componentLength: number;
} | null {
  if (!spkiAlg.params) {
    return null;
  }
  try {
    const curveOid = decodeOid(spkiAlg.params);
    switch (curveOid) {
      case OIDS.prime256v1:
        return { namedCurve: "P-256", componentLength: 32 };
      case OIDS.secp384r1:
        return { namedCurve: "P-384", componentLength: 48 };
      case OIDS.secp521r1:
        return { namedCurve: "P-521", componentLength: 66 };
      default:
        return null;
    }
  } catch {
    return null;
  }
}

/**
 * Converts a DER-encoded ASN.1 ECDSA signature (`SEQUENCE { r INTEGER, s INTEGER }`)
 * into fixed-width IEEE P1363 format (`r || s`) required by Web Crypto `subtle.verify`.
 */
export function derEcdsaToP1363(
  derSignature: Uint8Array,
  componentLength: number,
): Uint8Array {
  const seq = parseAsn1(derSignature);
  if (!isSequence(seq) || seq.children.length < 2) {
    throw new Error("Invalid DER ECDSA signature sequence.");
  }

  const rNode = seq.children[0];
  const sNode = seq.children[1];
  const rRaw = rNode.source.subarray(rNode.valueStart, rNode.valueEnd);
  const sRaw = sNode.source.subarray(sNode.valueStart, sNode.valueEnd);

  const output = new Uint8Array(componentLength * 2);

  const copyTrimmed = (src: Uint8Array, destOffset: number) => {
    let start = 0;
    while (start < src.length && src[start] === 0x00) {
      start += 1;
    }
    const len = src.length - start;
    if (len > componentLength) {
      throw new Error("ECDSA signature integer exceeds curve width.");
    }
    output.set(src.subarray(start), destOffset + (componentLength - len));
  };

  copyTrimmed(rRaw, 0);
  copyTrimmed(sRaw, componentLength);
  return output;
}

function parseRsassaPssParams(
  params: Asn1Node | null,
): { hash: WebCryptoHashName; saltLength: number } {
  let hash: WebCryptoHashName = "SHA-1";
  let saltLength = 20;

  if (!params || !isSequence(params)) {
    return { hash, saltLength };
  }

  for (const field of params.children) {
    if (isContextTag(field, 0) && field.children[0]) {
      const hashAlg = parseAlgorithmIdentifier(field.children[0]);
      const mapped = oidToWebCryptoHash(hashAlg.oid);
      if (mapped) {
        hash = mapped;
      }
    } else if (isContextTag(field, 2) && field.children[0]) {
      saltLength = decodeIntegerNumber(field.children[0]);
    }
  }

  return { hash, saltLength };
}

function resolveSignatureHash(
  sigAlgOid: string,
  fallbackDigestOid: string | null,
): WebCryptoHashName | null {
  switch (sigAlgOid) {
    case OIDS.sha1WithRSAEncryption:
    case OIDS.ecdsaWithSHA1:
      return "SHA-1";
    case OIDS.sha256WithRSAEncryption:
    case OIDS.ecdsaWithSHA256:
      return "SHA-256";
    case OIDS.sha384WithRSAEncryption:
    case OIDS.ecdsaWithSHA384:
      return "SHA-384";
    case OIDS.sha512WithRSAEncryption:
    case OIDS.ecdsaWithSHA512:
      return "SHA-512";
    case OIDS.rsaEncryption:
    case OIDS.idEcPublicKey:
      return fallbackDigestOid ? oidToWebCryptoHash(fallbackDigestOid) : null;
    default:
      return null;
  }
}

export type VerifySignatureOutcome =
  | { supported: true; valid: boolean }
  | { supported: false; reason: string };

/**
 * Verifies a raw signature over `data` using the public key in `cert`.
 */
export async function verifyWithCertificate(
  cert: ParsedX509Certificate,
  sigAlg: AlgorithmIdentifier,
  signatureBytes: Uint8Array,
  data: Uint8Array,
  fallbackDigestOid: string | null = null,
): Promise<VerifySignatureOutcome> {
  if (!globalThis.crypto?.subtle) {
    return {
      supported: false,
      reason: "Web Crypto API (crypto.subtle) is not available in this environment.",
    };
  }

  // RSA-PSS
  if (sigAlg.oid === OIDS.idRsassaPss) {
    const pssParams = parseRsassaPssParams(sigAlg.params);
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      ensureArrayBuffer(cert.spkiBytes),
      { name: "RSA-PSS", hash: pssParams.hash },
      false,
      ["verify"],
    );
    const valid = await globalThis.crypto.subtle.verify(
      { name: "RSA-PSS", saltLength: pssParams.saltLength },
      key,
      ensureArrayBuffer(signatureBytes),
      ensureArrayBuffer(data),
    );
    return { supported: true, valid };
  }

  const hash = resolveSignatureHash(sigAlg.oid, fallbackDigestOid);
  if (!hash) {
    return {
      supported: false,
      reason: `Unsupported signature algorithm (${oidToDisplayName(sigAlg.oid)}).`,
    };
  }

  // RSA PKCS#1 v1.5
  if (
    cert.spkiAlgorithm.oid === OIDS.rsaEncryption ||
    cert.spkiAlgorithm.oid === OIDS.idRsassaPss
  ) {
    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      ensureArrayBuffer(cert.spkiBytes),
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["verify"],
    );
    const valid = await globalThis.crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      ensureArrayBuffer(signatureBytes),
      ensureArrayBuffer(data),
    );
    return { supported: true, valid };
  }

  // ECDSA
  if (cert.spkiAlgorithm.oid === OIDS.idEcPublicKey) {
    const curveInfo = getEcCurveInfo(cert.spkiAlgorithm);
    if (!curveInfo) {
      return {
        supported: false,
        reason: "Unsupported elliptic curve in signer certificate.",
      };
    }

    const p1363Signature = derEcdsaToP1363(
      signatureBytes,
      curveInfo.componentLength,
    );

    const key = await globalThis.crypto.subtle.importKey(
      "spki",
      ensureArrayBuffer(cert.spkiBytes),
      { name: "ECDSA", namedCurve: curveInfo.namedCurve },
      false,
      ["verify"],
    );
    const valid = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash },
      key,
      ensureArrayBuffer(p1363Signature),
      ensureArrayBuffer(data),
    );
    return { supported: true, valid };
  }

  return {
    supported: false,
    reason: `Unsupported public key algorithm (${oidToDisplayName(cert.spkiAlgorithm.oid)}).`,
  };
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Walks embedded certificates starting at the signer certificate and verifies
 * cryptographic issuer signatures locally. When `trustedCertificates` are supplied
 * from the user's browser-local Trust Store, marks chains terminating at a trusted
 * anchor as `trusted-local`.
 */
export async function verifyEmbeddedCertificateChain(
  signerCert: ParsedX509Certificate,
  embeddedCerts: ParsedX509Certificate[],
  trustedCertificates: ParsedX509Certificate[] = [],
): Promise<{
  status: CertificateTrustStatus;
  detail: string;
  embeddedCount: number;
  links: CertificateChainLink[];
}> {
  const links: CertificateChainLink[] = [];
  const visited = new Set<string>();
  const trustedFingerprints = new Set(
    trustedCertificates.map((c) => c.info.sha256Fingerprint),
  );
  const candidatePool = [...embeddedCerts, ...trustedCertificates];

  let current: ParsedX509Certificate | null = signerCert;
  let allSignaturesValid = true;
  let reachedSelfSigned = false;
  let reachedTrustedAnchor = false;

  while (current && !visited.has(current.info.sha256Fingerprint)) {
    visited.add(current.info.sha256Fingerprint);
    const isCurrentTrusted = trustedFingerprints.has(
      current.info.sha256Fingerprint,
    );

    let issuerCert: ParsedX509Certificate | null = null;
    if (current.info.isSelfSigned) {
      issuerCert = current;
      reachedSelfSigned = true;
    } else {
      issuerCert =
        candidatePool.find((candidate) => {
          if (!bytesEqual(candidate.rawSubjectDer, current!.rawIssuerDer)) {
            return false;
          }
          if (
            current!.authorityKeyIdentifierHex &&
            candidate.subjectKeyIdentifierHex &&
            current!.authorityKeyIdentifierHex !== candidate.subjectKeyIdentifierHex
          ) {
            return false;
          }
          return true;
        }) ?? null;
    }

    let sigValid: boolean | null = null;
    if (issuerCert) {
      try {
        const outcome = await verifyWithCertificate(
          issuerCert,
          current.signatureAlgorithm,
          current.signatureBytes,
          current.tbsBytes,
        );
        if (outcome.supported) {
          sigValid = outcome.valid;
          if (!outcome.valid) {
            allSignaturesValid = false;
          }
        }
      } catch {
        sigValid = false;
        allSignaturesValid = false;
      }
    }

    links.push({
      subject:
        current.info.subject.commonName ??
        (current.info.subject.formatted || "Unknown Subject"),
      issuer:
        current.info.issuer.commonName ??
        (current.info.issuer.formatted || "Unknown Issuer"),
      serialNumberHex: current.serialNumberHex,
      sha256Fingerprint: current.info.sha256Fingerprint,
      isSelfSigned: current.info.isSelfSigned,
      isCa: current.info.isCa,
      signatureValid: sigValid,
      validityStatus: current.info.validityStatus,
      certDerBase64: toBase64(current.rawDer),
    });

    if (isCurrentTrusted && (sigValid === true || current === signerCert)) {
      reachedTrustedAnchor = true;
      if (sigValid !== false) {
        break;
      }
    }

    if (
      issuerCert &&
      trustedFingerprints.has(issuerCert.info.sha256Fingerprint) &&
      sigValid === true &&
      !visited.has(issuerCert.info.sha256Fingerprint)
    ) {
      reachedTrustedAnchor = true;
      // Include the trusted issuer link too so the UI displays the complete chain.
      links.push({
        subject:
          issuerCert.info.subject.commonName ??
          (issuerCert.info.subject.formatted || "Unknown Subject"),
        issuer:
          issuerCert.info.issuer.commonName ??
          (issuerCert.info.issuer.formatted || "Unknown Issuer"),
        serialNumberHex: issuerCert.serialNumberHex,
        sha256Fingerprint: issuerCert.info.sha256Fingerprint,
        isSelfSigned: issuerCert.info.isSelfSigned,
        isCa: issuerCert.info.isCa,
        signatureValid: true,
        validityStatus: issuerCert.info.validityStatus,
        certDerBase64: toBase64(issuerCert.rawDer),
      });
      break;
    }

    if (current.info.isSelfSigned) {
      break;
    }
    current = issuerCert;
  }

  if (!allSignaturesValid) {
    return {
      status: "chain-invalid",
      detail:
        "One or more certificate signatures in the embedded chain failed cryptographic verification.",
      embeddedCount: embeddedCerts.length,
      links,
    };
  }

  if (reachedTrustedAnchor) {
    return {
      status: "trusted-local",
      detail:
        "Certificate chain verified against a certificate in your local PDFVerify Trust Store.",
      embeddedCount: embeddedCerts.length,
      links,
    };
  }

  if (signerCert.info.isSelfSigned) {
    return {
      status: "self-signed",
      detail:
        "Signed with a self-signed certificate. Add it to your local Trust Store only after confirming the fingerprint out-of-band.",
      embeddedCount: embeddedCerts.length,
      links,
    };
  }

  if (reachedSelfSigned) {
    return {
      status: "chain-valid-untrusted-root",
      detail:
        "Embedded certificate chain links verify locally, but the root CA is not in your local Trust Store yet.",
      embeddedCount: embeddedCerts.length,
      links,
    };
  }

  return {
    status: "chain-incomplete",
    detail:
      "The issuing CA certificate is not embedded in the PDF. Import the issuing CA into your local Trust Store to verify the full chain.",
    embeddedCount: embeddedCerts.length,
    links,
  };
}

import {
  type Asn1Node,
  bytesEqual,
  bytesToHex,
  decodeAsn1Time,
  decodeIntegerHex,
  decodeOid,
  encodeSignedAttrsAsDerSet,
  getOctetStringBytes,
  getRawBytes,
  isContextTag,
  isSequence,
  isSet,
  parseAsn1,
} from "@/lib/crypto/asn1";
import {
  isWeakAlgorithmOid,
  OIDS,
  oidToDisplayName,
  oidToWebCryptoHash,
} from "@/lib/crypto/oids";
import {
  evaluateValidityAt,
  parseAlgorithmIdentifier,
  parseX509Certificate,
  type ParsedX509Certificate,
  verifyEmbeddedCertificateChain,
  verifyWithCertificate,
} from "@/lib/crypto/x509";
import type {
  ByteRangeCheckResult,
  SignatureVerificationStatus,
  VerifiedSignatureResult,
} from "@/types/signature";

export interface SignatureVerificationInput {
  fieldId: string;
  fieldName: string;
  pageNumber: number | null;
  filter: string | null;
  subFilter: string | null;
  declaredSigningTime: string | null;
  byteRange: [number, number, number, number] | null;
  coversWholeDocument: boolean | null;
  modificationsAfterSignature: number | null;
  fileSize: number;
  signedDataSpans: Uint8Array[];
  pkcs7Bytes: Uint8Array;
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) {
    total += chunk.length;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.length;
  }
  return merged;
}

function ensureArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function checkTrailingPadding(pkcs7Bytes: Uint8Array, cmsEndOffset: number): {
  valid: boolean;
  warning: string | null;
} {
  for (let i = cmsEndOffset; i < pkcs7Bytes.length; i += 1) {
    if (pkcs7Bytes[i] !== 0x00) {
      return {
        valid: false,
        warning:
          "Non-zero bytes were found after the CMS/PKCS#7 structure inside /Contents.",
      };
    }
  }
  return { valid: true, warning: null };
}

function validateByteRange(
  input: SignatureVerificationInput,
  trailingPaddingValid: boolean | null,
): ByteRangeCheckResult {
  const issues: string[] = [];
  const { byteRange, fileSize, coversWholeDocument, modificationsAfterSignature } =
    input;

  if (!byteRange) {
    issues.push("Missing or malformed /ByteRange array in signature dictionary.");
    return {
      valid: false,
      byteRange: null,
      signedBytesLength: 0,
      coversWholeDocument,
      modificationsAfterSignature,
      trailingPaddingValid,
      issues,
    };
  }

  const [a, b, c, d] = byteRange;
  if (a !== 0) {
    issues.push(`ByteRange must start at offset 0 (found ${a}).`);
  }
  if (b <= 0 || d <= 0) {
    issues.push("ByteRange contains an empty signed segment.");
  }
  if (a + b >= c) {
    issues.push(
      "ByteRange segments overlap or leave no gap for the signature /Contents.",
    );
  }
  if (c + d > fileSize) {
    issues.push(
      `ByteRange end (${c + d}) exceeds actual file size (${fileSize} bytes).`,
    );
  }

  const expectedSignedLength = b + d;
  const actualSignedLength = input.signedDataSpans.reduce(
    (sum, span) => sum + span.length,
    0,
  );
  if (actualSignedLength !== expectedSignedLength) {
    issues.push(
      `Extracted signed data length (${actualSignedLength}) does not match ByteRange sum (${expectedSignedLength}).`,
    );
  }

  if (modificationsAfterSignature !== null && modificationsAfterSignature > 0) {
    issues.push(
      `Document has ${modificationsAfterSignature} incremental update${modificationsAfterSignature === 1 ? "" : "s"} appended after this signature.`,
    );
  } else if (coversWholeDocument === false) {
    issues.push("Signature ByteRange does not cover the entire file.");
  }

  const structuralValid =
    a === 0 &&
    b > 0 &&
    d > 0 &&
    a + b < c &&
    c + d <= fileSize &&
    actualSignedLength === expectedSignedLength;

  return {
    valid: structuralValid,
    byteRange,
    signedBytesLength: actualSignedLength,
    coversWholeDocument,
    modificationsAfterSignature,
    trailingPaddingValid,
    issues,
  };
}

function parseSignedAttributes(signedAttrsNode: Asn1Node): {
  contentTypeOid: string | null;
  messageDigest: Uint8Array | null;
  signingTime: Date | null;
} {
  let contentTypeOid: string | null = null;
  let messageDigest: Uint8Array | null = null;
  let signingTime: Date | null = null;

  for (const attr of signedAttrsNode.children) {
    if (!isSequence(attr) || attr.children.length < 2) {
      continue;
    }
    const oid = decodeOid(attr.children[0]);
    const valuesSet = attr.children[1];
    if (!isSet(valuesSet) || valuesSet.children.length === 0) {
      continue;
    }
    const firstVal = valuesSet.children[0];

    if (oid === OIDS.contentType) {
      try {
        contentTypeOid = decodeOid(firstVal);
      } catch {
        // Ignore malformed attribute value.
      }
    } else if (oid === OIDS.messageDigest) {
      try {
        messageDigest = getOctetStringBytes(firstVal);
      } catch {
        // Ignore malformed attribute value.
      }
    } else if (oid === OIDS.signingTime) {
      signingTime = decodeAsn1Time(firstVal);
    }
  }

  return { contentTypeOid, messageDigest, signingTime };
}

function hasTimestampToken(unsignedAttrsNode: Asn1Node | null): boolean {
  if (!unsignedAttrsNode) {
    return false;
  }
  for (const attr of unsignedAttrsNode.children) {
    if (!isSequence(attr) || attr.children.length < 2) {
      continue;
    }
    try {
      const oid = decodeOid(attr.children[0]);
      if (oid === OIDS.signatureTimeStampToken) {
        return true;
      }
    } catch {
      continue;
    }
  }
  return false;
}

function matchSignerCertificate(
  sidNode: Asn1Node,
  certs: ParsedX509Certificate[],
): ParsedX509Certificate | null {
  // SignerIdentifier ::= CHOICE {
  //   issuerAndSerialNumber IssuerAndSerialNumber,
  //   subjectKeyIdentifier [0] SubjectKeyIdentifier }
  if (isSequence(sidNode) && sidNode.children.length >= 2) {
    const rawIssuer = getRawBytes(sidNode.children[0]);
    let serialHex = "";
    try {
      serialHex = decodeIntegerHex(sidNode.children[1]);
    } catch {
      return null;
    }
    return (
      certs.find(
        (cert) =>
          cert.serialNumberHex === serialHex &&
          bytesEqual(cert.rawIssuerDer, rawIssuer),
      ) ?? null
    );
  }

  if (isContextTag(sidNode, 0)) {
    const skiBytes = sidNode.source.subarray(sidNode.valueStart, sidNode.valueEnd);
    const skiHex = bytesToHex(skiBytes).toUpperCase();
    return (
      certs.find((cert) => cert.subjectKeyIdentifierHex === skiHex) ?? null
    );
  }

  return null;
}

function buildBaseResult(
  input: SignatureVerificationInput,
  status: SignatureVerificationStatus,
  summary: string,
): VerifiedSignatureResult {
  return {
    fieldId: input.fieldId,
    fieldName: input.fieldName,
    pageNumber: input.pageNumber,
    status,
    summary,
    subFilter: input.subFilter,
    filter: input.filter,
    digestAlgorithm: null,
    digestAlgorithmOid: null,
    signatureAlgorithm: null,
    signatureAlgorithmOid: null,
    hasSignedAttributes: false,
    digestCheck: {
      status: "missing",
      computedHex: null,
      expectedHex: null,
      detail: "Digest verification did not complete.",
    },
    cryptoCheck: {
      status: "error",
      detail: "Cryptographic signature verification did not complete.",
    },
    byteRangeCheck: validateByteRange(input, null),
    signingTime: {
      declared: input.declaredSigningTime,
      cmsSigningTime: null,
      timestampToken: {
        present: false,
        note: "No embedded RFC 3161 timestamp token found.",
      },
    },
    signerCertificate: null,
    certificateChain: {
      status: "missing",
      detail: "No signer certificate available.",
      embeddedCount: 0,
      links: [],
    },
    weakAlgorithmWarnings: [],
    warnings: [],
    errors: [],
  };
}

export async function verifySignaturePayload(
  input: SignatureVerificationInput,
  now: Date = new Date(),
  trustedCertificates: ParsedX509Certificate[] = [],
): Promise<VerifiedSignatureResult> {
  const normalizedSubFilter = input.subFilter?.trim() ?? null;

  // Check SubFilter support first.
  if (normalizedSubFilter === "adbe.x509.rsa_sha1") {
    const res = buildBaseResult(
      input,
      "unsupported",
      "Legacy adbe.x509.rsa_sha1 format is not supported by the CMS verifier.",
    );
    res.warnings.push(
      "This signature uses the deprecated adbe.x509.rsa_sha1 format instead of CMS/PKCS#7.",
    );
    return res;
  }

  const isSupportedSubFilter =
    normalizedSubFilter === null ||
    normalizedSubFilter === "adbe.pkcs7.detached" ||
    normalizedSubFilter === "ETSI.CAdES.detached" ||
    normalizedSubFilter === "adbe.pkcs7.sha1";

  if (!isSupportedSubFilter) {
    const res = buildBaseResult(
      input,
      "unsupported",
      `Unsupported signature SubFilter (${normalizedSubFilter}).`,
    );
    res.warnings.push(
      "PDFVerify supports adbe.pkcs7.detached, ETSI.CAdES.detached, and adbe.pkcs7.sha1.",
    );
    return res;
  }

  if (!input.pkcs7Bytes || input.pkcs7Bytes.length === 0) {
    const res = buildBaseResult(
      input,
      "invalid",
      "Signature dictionary contains empty /Contents bytes.",
    );
    res.errors.push("No CMS/PKCS#7 payload found in /Contents.");
    return res;
  }

  // Detect unfilled placeholder /Contents (all 0x00 or all 0xFF).
  const firstByte = input.pkcs7Bytes[0];
  if (
    (firstByte === 0x00 || firstByte === 0xff) &&
    input.pkcs7Bytes.every((b) => b === firstByte)
  ) {
    const res = buildBaseResult(
      input,
      "invalid",
      `Signature /Contents is an unfilled placeholder (all 0x${firstByte.toString(16).padStart(2, "0").toUpperCase()} bytes).`,
    );
    res.errors.push(
      "This PDF signature slot was reserved but never populated with CMS/PKCS#7 data.",
    );
    return res;
  }

  let cmsBytes = input.pkcs7Bytes;
  // Support double-hex-encoded or Base64/PEM-encoded CMS payloads found in some older signers.
  if (cmsBytes[0] !== 0x30) {
    const asText = new TextDecoder("latin1")
      .decode(cmsBytes.subarray(0, Math.min(cmsBytes.length, 64)))
      .trim();
    if (/^[0-9a-fA-F]{16,}$/.test(asText)) {
      const fullHex = new TextDecoder("latin1")
        .decode(cmsBytes)
        .replace(/[\s\0]+/g, "");
      if (fullHex.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(fullHex)) {
        const decoded = new Uint8Array(fullHex.length / 2);
        for (let i = 0; i < decoded.length; i += 1) {
          decoded[i] = parseInt(fullHex.slice(i * 2, i * 2 + 2), 16);
        }
        if (decoded[0] === 0x30) {
          cmsBytes = decoded;
        }
      }
    } else if (/^(-----BEGIN|MI[A-Za-z0-9+/])/.test(asText)) {
      try {
        const b64 = new TextDecoder("latin1")
          .decode(cmsBytes)
          .replace(/-----[A-Z ]+-----/g, "")
          .replace(/[\s\0]+/g, "");
        const binary = atob(b64);
        const decoded = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
          decoded[i] = binary.charCodeAt(i);
        }
        if (decoded[0] === 0x30) {
          cmsBytes = decoded;
        }
      } catch {
        // Keep original bytes so ASN.1 error reports accurately.
      }
    }
  }

  let contentInfo: Asn1Node;
  try {
    contentInfo = parseAsn1(cmsBytes, 0, cmsBytes.length);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    const res = buildBaseResult(
      input,
      "invalid",
      "Signature /Contents is not valid ASN.1 CMS/PKCS#7 data.",
    );
    res.errors.push(`ASN.1 parse error: ${msg}`);
    return res;
  }

  const paddingCheck = checkTrailingPadding(cmsBytes, contentInfo.end);
  const byteRangeCheck = validateByteRange(input, paddingCheck.valid);

  const warnings: string[] = [];
  const errors: string[] = [];
  const weakAlgorithmWarnings: string[] = [];

  if (paddingCheck.warning) {
    warnings.push(paddingCheck.warning);
  }

  if (!isSequence(contentInfo) || contentInfo.children.length < 2) {
    const res = buildBaseResult(
      input,
      "invalid",
      "Malformed CMS ContentInfo structure.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("CMS ContentInfo must be a SEQUENCE with contentType and content.");
    return res;
  }

  let contentTypeOid = "";
  try {
    contentTypeOid = decodeOid(contentInfo.children[0]);
  } catch {
    const res = buildBaseResult(
      input,
      "invalid",
      "Could not decode CMS ContentInfo contentType OID.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("Invalid contentType OID in CMS ContentInfo.");
    return res;
  }

  if (contentTypeOid !== OIDS.idSignedData) {
    const res = buildBaseResult(
      input,
      "unsupported",
      `CMS contentType is not SignedData (${contentTypeOid}).`,
    );
    res.byteRangeCheck = byteRangeCheck;
    return res;
  }

  const signedDataWrapper = contentInfo.children[1];
  if (
    !isContextTag(signedDataWrapper, 0) ||
    !signedDataWrapper.children[0] ||
    !isSequence(signedDataWrapper.children[0])
  ) {
    const res = buildBaseResult(
      input,
      "invalid",
      "Malformed CMS SignedData wrapper.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("Expected [0] EXPLICIT SEQUENCE SignedData.");
    return res;
  }

  const signedData = signedDataWrapper.children[0];
  // SignedData ::= SEQUENCE {
  //   version CMSVersion,
  //   digestAlgorithms DigestAlgorithmIdentifiers,
  //   encapContentInfo EncapsulatedContentInfo,
  //   certificates [0] IMPLICIT CertificateSet OPTIONAL,
  //   crls [1] IMPLICIT RevocationInfoChoices OPTIONAL,
  //   signerInfos SignerInfos }
  if (signedData.children.length < 4) {
    const res = buildBaseResult(
      input,
      "invalid",
      "Truncated CMS SignedData sequence.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("SignedData is missing required fields.");
    return res;
  }

  const encapContentInfo = signedData.children[2];
  let encapContentBytes: Uint8Array | null = null;
  if (isSequence(encapContentInfo) && encapContentInfo.children.length >= 2) {
    const eContentWrap = encapContentInfo.children[1];
    if (isContextTag(eContentWrap, 0) && eContentWrap.children[0]) {
      try {
        encapContentBytes = getOctetStringBytes(eContentWrap.children[0]);
      } catch {
        warnings.push("Could not extract encapsulated content bytes from SignedData.");
      }
    }
  }

  let cursor = 3;
  let certificatesNode: Asn1Node | null = null;
  if (isContextTag(signedData.children[cursor], 0)) {
    certificatesNode = signedData.children[cursor];
    cursor += 1;
  }
  if (isContextTag(signedData.children[cursor], 1)) {
    // Skip embedded CRLs; we do not claim revocation status without live/trusted CRL verification.
    cursor += 1;
  }

  const signerInfosNode = signedData.children[cursor];
  if (!isSet(signerInfosNode) || signerInfosNode.children.length === 0) {
    const res = buildBaseResult(
      input,
      "invalid",
      "CMS SignedData contains no SignerInfo entries.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("No SignerInfo found inside SignedData.");
    return res;
  }

  if (signerInfosNode.children.length > 1) {
    warnings.push(
      `This signature container has ${signerInfosNode.children.length} SignerInfo entries; verifying the first signer.`,
    );
  }

  const signerInfo = signerInfosNode.children[0];
  if (!isSequence(signerInfo) || signerInfo.children.length < 5) {
    const res = buildBaseResult(
      input,
      "invalid",
      "Malformed CMS SignerInfo structure.",
    );
    res.byteRangeCheck = byteRangeCheck;
    res.errors.push("SignerInfo is missing required fields.");
    return res;
  }

  // SignerInfo ::= SEQUENCE {
  //   version, sid, digestAlgorithm, signedAttrs [0] OPTIONAL,
  //   signatureAlgorithm, signature, unsignedAttrs [1] OPTIONAL }
  let siIdx = 1; // skip version
  const sidNode = signerInfo.children[siIdx];
  siIdx += 1;

  const digestAlg = parseAlgorithmIdentifier(signerInfo.children[siIdx]);
  siIdx += 1;

  let signedAttrsNode: Asn1Node | null = null;
  if (isContextTag(signerInfo.children[siIdx], 0)) {
    signedAttrsNode = signerInfo.children[siIdx];
    siIdx += 1;
  }

  const signatureAlg = parseAlgorithmIdentifier(signerInfo.children[siIdx]);
  siIdx += 1;

  const signatureValueNode = signerInfo.children[siIdx];
  siIdx += 1;

  let unsignedAttrsNode: Asn1Node | null = null;
  if (isContextTag(signerInfo.children[siIdx], 1)) {
    unsignedAttrsNode = signerInfo.children[siIdx];
  }

  const signatureBytes = getOctetStringBytes(signatureValueNode);
  const parsedAttrs = signedAttrsNode
    ? parseSignedAttributes(signedAttrsNode)
    : { contentTypeOid: null, messageDigest: null, signingTime: null };

  // Parse all embedded X.509 certificates.
  const embeddedCerts: ParsedX509Certificate[] = [];
  if (certificatesNode) {
    for (const child of certificatesNode.children) {
      if (isSequence(child)) {
        try {
          const parsedCert = await parseX509Certificate(
            child,
            now,
            parsedAttrs.signingTime,
          );
          embeddedCerts.push(parsedCert);
        } catch {
          warnings.push("One embedded certificate in SignedData could not be parsed.");
        }
      }
    }
  }

  const signerCert = matchSignerCertificate(sidNode, embeddedCerts);
  if (signerCert && parsedAttrs.signingTime) {
    signerCert.info.validAtSigningTime = evaluateValidityAt(
      signerCert.notBeforeDate,
      signerCert.notAfterDate,
      parsedAttrs.signingTime,
    );
  }

  // Flag weak algorithms.
  if (isWeakAlgorithmOid(digestAlg.oid)) {
    weakAlgorithmWarnings.push(
      `Signature uses weak digest algorithm ${oidToDisplayName(digestAlg.oid)}.`,
    );
  }
  if (isWeakAlgorithmOid(signatureAlg.oid)) {
    weakAlgorithmWarnings.push(
      `Signature uses weak signature algorithm ${oidToDisplayName(signatureAlg.oid)}.`,
    );
  }
  if (signerCert && isWeakAlgorithmOid(signerCert.signatureAlgorithm.oid)) {
    weakAlgorithmWarnings.push(
      `Signer certificate uses weak algorithm ${signerCert.info.signatureAlgorithm}.`,
    );
  }

  if (normalizedSubFilter === "adbe.pkcs7.sha1") {
    weakAlgorithmWarnings.push(
      "adbe.pkcs7.sha1 is a legacy SHA-1 signature format.",
    );
  }

  // Step 1: Compute and compare message digest.
  const signedBytes = concatBytes(input.signedDataSpans);
  const webCryptoHash = oidToWebCryptoHash(digestAlg.oid);

  let digestCheck: VerifiedSignatureResult["digestCheck"];
  if (!webCryptoHash) {
    digestCheck = {
      status: "unsupported",
      computedHex: null,
      expectedHex: parsedAttrs.messageDigest
        ? bytesToHex(parsedAttrs.messageDigest).toUpperCase()
        : null,
      detail: `Unsupported digest algorithm (${oidToDisplayName(digestAlg.oid)}).`,
    };
  } else {
    const computedDigest = new Uint8Array(
      await globalThis.crypto.subtle.digest(
        webCryptoHash,
        ensureArrayBuffer(signedBytes),
      ),
    );
    const computedHex = bytesToHex(computedDigest).toUpperCase();

    if (normalizedSubFilter === "adbe.pkcs7.sha1") {
      // In adbe.pkcs7.sha1, the SHA-1 digest of the PDF byte range is placed in eContent.
      const sha1OfRange = new Uint8Array(
        await globalThis.crypto.subtle.digest(
          "SHA-1",
          ensureArrayBuffer(signedBytes),
        ),
      );
      if (!encapContentBytes) {
        digestCheck = {
          status: "missing",
          computedHex: bytesToHex(sha1OfRange).toUpperCase(),
          expectedHex: null,
          detail: "Encapsulated SHA-1 digest is missing from adbe.pkcs7.sha1 SignedData.",
        };
      } else if (!bytesEqual(sha1OfRange, encapContentBytes)) {
        digestCheck = {
          status: "mismatch",
          computedHex: bytesToHex(sha1OfRange).toUpperCase(),
          expectedHex: bytesToHex(encapContentBytes).toUpperCase(),
          detail: "Computed PDF SHA-1 hash does not match the digest stored inside the signature.",
        };
      } else if (signedAttrsNode && parsedAttrs.messageDigest) {
        // Also verify messageDigest attribute covers eContent.
        const eContentDigest = new Uint8Array(
          await globalThis.crypto.subtle.digest(
            webCryptoHash,
            ensureArrayBuffer(encapContentBytes),
          ),
        );
        const match = bytesEqual(eContentDigest, parsedAttrs.messageDigest);
        digestCheck = {
          status: match ? "match" : "mismatch",
          computedHex: bytesToHex(eContentDigest).toUpperCase(),
          expectedHex: bytesToHex(parsedAttrs.messageDigest).toUpperCase(),
          detail: match
            ? "PDF SHA-1 digest and CMS messageDigest attribute both match."
            : "CMS messageDigest attribute does not match encapsulated SHA-1 digest.",
        };
      } else {
        digestCheck = {
          status: "match",
          computedHex: bytesToHex(sha1OfRange).toUpperCase(),
          expectedHex: bytesToHex(encapContentBytes).toUpperCase(),
          detail: "Computed PDF SHA-1 hash matches the encapsulated digest.",
        };
      }
    } else if (signedAttrsNode) {
      if (!parsedAttrs.messageDigest) {
        digestCheck = {
          status: "missing",
          computedHex,
          expectedHex: null,
          detail: "Signed attributes are present, but messageDigest attribute is missing.",
        };
      } else {
        const expectedHex = bytesToHex(parsedAttrs.messageDigest).toUpperCase();
        const match = bytesEqual(computedDigest, parsedAttrs.messageDigest);
        digestCheck = {
          status: match ? "match" : "mismatch",
          computedHex,
          expectedHex,
          detail: match
            ? `Computed ${webCryptoHash} digest matches the signed messageDigest attribute.`
            : `Computed ${webCryptoHash} digest does NOT match the signed messageDigest attribute — the document bytes were modified.`,
        };
      }
    } else {
      // No signedAttrs: signature is directly over the raw PDF signed bytes.
      digestCheck = {
        status: "match",
        computedHex,
        expectedHex: null,
        detail: `No signed attributes; cryptographic signature is verified directly over the signed PDF bytes (${webCryptoHash}).`,
      };
    }
  }

  // Step 2: Verify cryptographic signature with signer certificate's public key.
  let cryptoCheck: VerifiedSignatureResult["cryptoCheck"];
  if (!signerCert) {
    cryptoCheck = {
      status: "missing-cert",
      detail:
        "Could not locate the matching signer certificate inside the embedded CMS certificate set.",
    };
  } else {
    const dataToVerify = signedAttrsNode
      ? encodeSignedAttrsAsDerSet(signedAttrsNode)
      : normalizedSubFilter === "adbe.pkcs7.sha1" && encapContentBytes
        ? encapContentBytes
        : signedBytes;

    try {
      const outcome = await verifyWithCertificate(
        signerCert,
        signatureAlg,
        signatureBytes,
        dataToVerify,
        digestAlg.oid,
      );
      if (!outcome.supported) {
        cryptoCheck = {
          status: "unsupported",
          detail: outcome.reason,
        };
      } else if (outcome.valid) {
        cryptoCheck = {
          status: "valid",
          detail: `Signature mathematically verified using ${signerCert.info.publicKeyAlgorithm}${signerCert.info.publicKeyDetails ? ` (${signerCert.info.publicKeyDetails})` : ""} public key.`,
        };
      } else {
        cryptoCheck = {
          status: "invalid",
          detail:
            "Cryptographic signature verification failed against the signer certificate's public key.",
        };
      }
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      cryptoCheck = {
        status: "error",
        detail: `Web Crypto verification error: ${msg}`,
      };
    }
  }

  // Step 3: Embedded certificate chain verification (plus optional local Trust Store anchors).
  const certificateChain = signerCert
    ? await verifyEmbeddedCertificateChain(
        signerCert,
        embeddedCerts,
        trustedCertificates,
      )
    : {
        status: "missing" as const,
        detail: "Signer certificate is not embedded in the PDF.",
        embeddedCount: embeddedCerts.length,
        links: [],
      };

  // Certificate validity warnings
  if (signerCert?.info.validityStatus === "expired") {
    warnings.push("Signer certificate is currently expired.");
  } else if (signerCert?.info.validityStatus === "not-yet-valid") {
    warnings.push("Signer certificate is not yet valid.");
  }

  const tsPresent = hasTimestampToken(unsignedAttrsNode);

  // Determine overall status honestly.
  let status: SignatureVerificationStatus;
  let summary: string;

  if (
    !byteRangeCheck.valid ||
    digestCheck.status === "mismatch" ||
    cryptoCheck.status === "invalid" ||
    certificateChain.status === "chain-invalid"
  ) {
    status = "invalid";
    if (!byteRangeCheck.valid) {
      summary = "Invalid ByteRange — signature boundaries are malformed.";
    } else if (digestCheck.status === "mismatch") {
      summary = "Invalid signature — document digest does not match signed hash.";
    } else if (cryptoCheck.status === "invalid") {
      summary = "Invalid signature — cryptographic check failed.";
    } else {
      summary = "Invalid signature — embedded certificate chain signature failed.";
    }
  } else if (
    digestCheck.status === "unsupported" ||
    cryptoCheck.status === "unsupported"
  ) {
    status = "unsupported";
    summary = "Unsupported cryptographic algorithm — signature could not be verified locally.";
  } else if (
    digestCheck.status === "missing" ||
    cryptoCheck.status === "missing-cert" ||
    cryptoCheck.status === "error"
  ) {
    status = "error";
    summary =
      cryptoCheck.status === "missing-cert"
        ? "Signer certificate not embedded — could not verify signature."
        : "Signature could not be fully verified due to missing or invalid fields.";
  } else if (
    byteRangeCheck.coversWholeDocument === false ||
    (byteRangeCheck.modificationsAfterSignature !== null &&
      byteRangeCheck.modificationsAfterSignature > 0)
  ) {
    status = "valid-modified";
    summary =
      certificateChain.status === "trusted-local"
        ? "Signature valid & trusted locally, but the PDF was modified after signing."
        : "Cryptographic integrity valid, but the PDF was modified after this signature (trust unverified).";
  } else {
    status = "valid";
    summary =
      certificateChain.status === "trusted-local"
        ? "Signature valid and trusted via your local Trust Store (covers the whole document)."
        : "Cryptographic integrity valid and covers the whole document (external trust unverified).";
  }

  return {
    fieldId: input.fieldId,
    fieldName: input.fieldName,
    pageNumber: input.pageNumber,
    status,
    summary,
    subFilter: input.subFilter,
    filter: input.filter,
    digestAlgorithm: oidToDisplayName(digestAlg.oid),
    digestAlgorithmOid: digestAlg.oid,
    signatureAlgorithm: oidToDisplayName(signatureAlg.oid),
    signatureAlgorithmOid: signatureAlg.oid,
    hasSignedAttributes: Boolean(signedAttrsNode),
    digestCheck,
    cryptoCheck,
    byteRangeCheck,
    signingTime: {
      declared: input.declaredSigningTime,
      cmsSigningTime: parsedAttrs.signingTime
        ? parsedAttrs.signingTime.toISOString()
        : null,
      timestampToken: {
        present: tsPresent,
        note: tsPresent
          ? "RFC 3161 timestamp token detected (TSA trust is not verified offline)."
          : "No embedded RFC 3161 timestamp token found.",
      },
    },
    signerCertificate: signerCert?.info ?? null,
    certificateChain,
    weakAlgorithmWarnings,
    warnings,
    errors,
  };
}

import { bytesToColonHex } from "@/lib/crypto/asn1";
import {
  derAlgorithmIdentifier,
  derBitString,
  derBoolean,
  derContext,
  derIa5String,
  derIntegerFromBytes,
  derNull,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  derSmallInteger,
  derToPem,
  derUtcTime,
  derUtf8String,
  ieeeP1363ToDerEcdsa,
} from "@/lib/crypto/der-encoder";
import { OIDS } from "@/lib/crypto/oids";
import { sha256Digest } from "@/lib/crypto/x509";
import type { SigningAlgorithm } from "@/types/signing";

export interface LocalSigningIdentity {
  algorithm: SigningAlgorithm;
  privateKey: CryptoKey;
  certificateDer: Uint8Array;
  certificatePem: string;
  issuerDer: Uint8Array;
  serialDer: Uint8Array;
  sha256Fingerprint: string;
  subjectFormatted: string;
}

function ensureArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function buildNameDer(options: {
  commonName: string;
  organization?: string;
  email?: string;
}): { der: Uint8Array; formatted: string } {
  const rdns: Uint8Array[] = [];
  const formattedParts: string[] = [];

  if (options.organization?.trim()) {
    const org = options.organization.trim();
    rdns.push(derSet([derSequence([derOid(OIDS.organizationName), derUtf8String(org)])]));
    formattedParts.push(`O=${org}`);
  }

  const cn = options.commonName.trim() || "PDFVerify Local Signer";
  rdns.push(derSet([derSequence([derOid(OIDS.commonName), derUtf8String(cn)])]));
  formattedParts.push(`CN=${cn}`);

  if (options.email?.trim()) {
    const email = options.email.trim();
    rdns.push(derSet([derSequence([derOid(OIDS.emailAddress), derIa5String(email)])]));
    formattedParts.push(`E=${email}`);
  }

  return {
    der: derSequence(rdns),
    formatted: formattedParts.join(", "),
  };
}

function getSignatureAlgId(algorithm: SigningAlgorithm): Uint8Array {
  if (algorithm === "ECDSA-P256") {
    return derAlgorithmIdentifier(OIDS.ecdsaWithSHA256);
  }
  return derAlgorithmIdentifier(OIDS.sha256WithRSAEncryption, derNull());
}

async function signBytesWithIdentity(
  algorithm: SigningAlgorithm,
  privateKey: CryptoKey,
  data: Uint8Array,
): Promise<Uint8Array> {
  if (algorithm === "ECDSA-P256") {
    const rawSig = new Uint8Array(
      await globalThis.crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        privateKey,
        ensureArrayBuffer(data),
      ),
    );
    return ieeeP1363ToDerEcdsa(rawSig, 32);
  }

  return new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: "RSASSA-PKCS1-v1_5" },
      privateKey,
      ensureArrayBuffer(data),
    ),
  );
}

/**
 * Generates an ephemeral, non-extractable local keypair and a self-signed
 * X.509 v3 certificate entirely inside the browser via Web Crypto API.
 */
export async function generateLocalSigningIdentity(options: {
  commonName: string;
  organization?: string;
  email?: string;
  algorithm: SigningAlgorithm;
  validityDays?: number;
  now?: Date;
}): Promise<LocalSigningIdentity> {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API is unavailable in this browser context.");
  }

  const now = options.now ?? new Date();
  const validityDays = options.validityDays ?? 365;

  const keyPair =
    options.algorithm === "ECDSA-P256"
      ? await globalThis.crypto.subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["sign", "verify"],
        )
      : await globalThis.crypto.subtle.generateKey(
          {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
          },
          false,
          ["sign", "verify"],
        );

  const spkiDer = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey),
  );

  // Generate a random positive 128-bit serial number (MSB cleared for clean DER).
  const serialBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(serialBytes);
  serialBytes[0] = (serialBytes[0] & 0x7f) | 0x01;
  const serialDer = derIntegerFromBytes(serialBytes);

  const { der: nameDer, formatted: subjectFormatted } = buildNameDer({
    commonName: options.commonName,
    organization: options.organization,
    email: options.email,
  });

  const notBefore = new Date(now.getTime() - 60 * 1000);
  const notAfter = new Date(now.getTime() + validityDays * 24 * 60 * 60 * 1000);
  const validityDer = derSequence([derUtcTime(notBefore), derUtcTime(notAfter)]);

  const sigAlgDer = getSignatureAlgId(options.algorithm);

  // Extensions: BasicConstraints (CA:FALSE), KeyUsage (digitalSignature, nonRepudiation), SKI, optional SAN
  const spkiHash = await sha256Digest(spkiDer);
  const skiBytes = spkiHash.subarray(0, 20);

  const extensions: Uint8Array[] = [
    derSequence([
      derOid(OIDS.basicConstraints),
      derBoolean(true),
      derOctetString(derSequence([])),
    ]),
    derSequence([
      derOid(OIDS.keyUsage),
      derBoolean(true),
      derOctetString(derBitString(new Uint8Array([0xc0]), 6)),
    ]),
    derSequence([
      derOid(OIDS.subjectKeyIdentifier),
      derOctetString(derOctetString(skiBytes)),
    ]),
  ];

  if (options.email?.trim()) {
    const emailTag = derContext(1, new TextEncoder().encode(options.email.trim()), false);
    extensions.push(
      derSequence([
        derOid(OIDS.subjectAltName),
        derOctetString(derSequence([emailTag])),
      ]),
    );
  }

  const tbsCertificate = derSequence([
    derContext(0, derSmallInteger(2)), // v3
    serialDer,
    sigAlgDer,
    nameDer, // issuer
    validityDer,
    nameDer, // subject (self-signed)
    spkiDer,
    derContext(3, derSequence(extensions)),
  ]);

  const certSignature = await signBytesWithIdentity(
    options.algorithm,
    keyPair.privateKey,
    tbsCertificate,
  );

  const certificateDer = derSequence([
    tbsCertificate,
    sigAlgDer,
    derBitString(certSignature, 0),
  ]);

  const fingerprintBytes = await sha256Digest(certificateDer);

  return {
    algorithm: options.algorithm,
    privateKey: keyPair.privateKey,
    certificateDer,
    certificatePem: derToPem(certificateDer, "CERTIFICATE"),
    issuerDer: nameDer,
    serialDer,
    sha256Fingerprint: bytesToColonHex(fingerprintBytes),
    subjectFormatted,
  };
}

/**
 * Produces a DER-encoded CMS/PKCS#7 `ContentInfo` (`id-signedData`) for PDF
 * `adbe.pkcs7.detached` signatures with `signedAttrs` (`contentType`, `signingTime`,
 * and `messageDigest`).
 */
export async function createDetachedCmsSignature(options: {
  signedBytes: Uint8Array;
  identity: LocalSigningIdentity;
  signingTime?: Date;
}): Promise<Uint8Array> {
  const { signedBytes, identity } = options;
  const signingTime = options.signingTime ?? new Date();

  const digestAlgDer = derAlgorithmIdentifier(OIDS.sha256);
  const messageDigestBytes = await sha256Digest(signedBytes);

  const contentTypeAttr = derSequence([
    derOid(OIDS.contentType),
    derSet([derOid(OIDS.idData)]),
  ]);
  const signingTimeAttr = derSequence([
    derOid(OIDS.signingTime),
    derSet([derUtcTime(signingTime)]),
  ]);
  const messageDigestAttr = derSequence([
    derOid(OIDS.messageDigest),
    derSet([derOctetString(messageDigestBytes)]),
  ]);

  // RFC 5652 §5.4: sort attributes for SET OF encoding, sign the 0x31 SET OF DER,
  // and embed with [0] IMPLICIT tag inside SignerInfo.
  const signedAttrsSetDer = derSet([
    contentTypeAttr,
    signingTimeAttr,
    messageDigestAttr,
  ]);
  const signedAttrsImplicit = derContext(
    0,
    signedAttrsSetDer.subarray(
      signedAttrsSetDer[1] < 0x80 ? 2 : 2 + (signedAttrsSetDer[1] & 0x7f),
    ),
  );

  const signatureBytes = await signBytesWithIdentity(
    identity.algorithm,
    identity.privateKey,
    signedAttrsSetDer,
  );

  const sigAlgDer = getSignatureAlgId(identity.algorithm);

  const signerInfoDer = derSequence([
    derSmallInteger(1), // version 1 (IssuerAndSerialNumber)
    derSequence([identity.issuerDer, identity.serialDer]),
    digestAlgDer,
    signedAttrsImplicit,
    sigAlgDer,
    derOctetString(signatureBytes),
  ]);

  const encapContentInfoDer = derSequence([derOid(OIDS.idData)]);

  const signedDataDer = derSequence([
    derSmallInteger(1), // version 1
    derSet([digestAlgDer]),
    encapContentInfoDer,
    derContext(0, identity.certificateDer),
    derSet([signerInfoDer]),
  ]);

  return derSequence([
    derOid(OIDS.idSignedData),
    derContext(0, signedDataDer),
  ]);
}

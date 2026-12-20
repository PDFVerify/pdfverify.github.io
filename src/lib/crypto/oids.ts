export const OIDS = {
  // CMS Content Types
  idData: "1.2.840.113549.1.7.1",
  idSignedData: "1.2.840.113549.1.7.2",

  // Digest Algorithms
  sha1: "1.3.14.3.2.26",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
  md5: "1.2.840.113549.2.5",

  // Public Key Algorithms
  rsaEncryption: "1.2.840.113549.1.1.1",
  idRsassaPss: "1.2.840.113549.1.1.10",
  idEcPublicKey: "1.2.840.10045.2.1",

  // RSA Signature Algorithms
  md5WithRSAEncryption: "1.2.840.113549.1.1.4",
  sha1WithRSAEncryption: "1.2.840.113549.1.1.5",
  sha256WithRSAEncryption: "1.2.840.113549.1.1.11",
  sha384WithRSAEncryption: "1.2.840.113549.1.1.12",
  sha512WithRSAEncryption: "1.2.840.113549.1.1.13",
  idMgf1: "1.2.840.113549.1.1.8",

  // ECDSA Signature Algorithms
  ecdsaWithSHA1: "1.2.840.10045.4.1",
  ecdsaWithSHA256: "1.2.840.10045.4.3.2",
  ecdsaWithSHA384: "1.2.840.10045.4.3.3",
  ecdsaWithSHA512: "1.2.840.10045.4.3.4",

  // Elliptic Curves
  prime256v1: "1.2.840.10045.3.1.7",
  secp384r1: "1.3.132.0.34",
  secp521r1: "1.3.132.0.35",

  // CMS Attributes
  contentType: "1.2.840.113549.1.9.3",
  messageDigest: "1.2.840.113549.1.9.4",
  signingTime: "1.2.840.113549.1.9.5",
  signatureTimeStampToken: "1.2.840.113549.1.9.16.2.14",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",

  // X.500 DN Attributes
  commonName: "2.5.4.3",
  countryName: "2.5.4.6",
  localityName: "2.5.4.7",
  stateOrProvinceName: "2.5.4.8",
  organizationName: "2.5.4.10",
  organizationalUnitName: "2.5.4.11",
  serialNumber: "2.5.4.5",
  emailAddress: "1.2.840.113549.1.9.1",

  // X.509 Extensions
  subjectKeyIdentifier: "2.5.29.14",
  keyUsage: "2.5.29.15",
  subjectAltName: "2.5.29.17",
  basicConstraints: "2.5.29.19",
  authorityKeyIdentifier: "2.5.29.35",
} as const;

export type WebCryptoHashName = "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512";

export function oidToWebCryptoHash(oid: string): WebCryptoHashName | null {
  switch (oid) {
    case OIDS.sha1:
      return "SHA-1";
    case OIDS.sha256:
      return "SHA-256";
    case OIDS.sha384:
      return "SHA-384";
    case OIDS.sha512:
      return "SHA-512";
    default:
      return null;
  }
}

export function oidToDisplayName(oid: string): string {
  switch (oid) {
    case OIDS.sha1:
      return "SHA-1";
    case OIDS.sha256:
      return "SHA-256";
    case OIDS.sha384:
      return "SHA-384";
    case OIDS.sha512:
      return "SHA-512";
    case OIDS.md5:
      return "MD5";
    case OIDS.rsaEncryption:
      return "RSA";
    case OIDS.idRsassaPss:
      return "RSA-PSS";
    case OIDS.idEcPublicKey:
      return "ECDSA";
    case OIDS.md5WithRSAEncryption:
      return "MD5 with RSA";
    case OIDS.sha1WithRSAEncryption:
      return "SHA-1 with RSA";
    case OIDS.sha256WithRSAEncryption:
      return "SHA-256 with RSA";
    case OIDS.sha384WithRSAEncryption:
      return "SHA-384 with RSA";
    case OIDS.sha512WithRSAEncryption:
      return "SHA-512 with RSA";
    case OIDS.ecdsaWithSHA1:
      return "ECDSA with SHA-1";
    case OIDS.ecdsaWithSHA256:
      return "ECDSA with SHA-256";
    case OIDS.ecdsaWithSHA384:
      return "ECDSA with SHA-384";
    case OIDS.ecdsaWithSHA512:
      return "ECDSA with SHA-512";
    case OIDS.prime256v1:
      return "P-256";
    case OIDS.secp384r1:
      return "P-384";
    case OIDS.secp521r1:
      return "P-521";
    default:
      return oid;
  }
}

export function oidToDnShortLabel(oid: string): string {
  switch (oid) {
    case OIDS.commonName:
      return "CN";
    case OIDS.organizationName:
      return "O";
    case OIDS.organizationalUnitName:
      return "OU";
    case OIDS.countryName:
      return "C";
    case OIDS.stateOrProvinceName:
      return "ST";
    case OIDS.localityName:
      return "L";
    case OIDS.emailAddress:
      return "E";
    case OIDS.serialNumber:
      return "SERIALNUMBER";
    default:
      return oid;
  }
}

export function isWeakAlgorithmOid(oid: string): boolean {
  return (
    oid === OIDS.md5 ||
    oid === OIDS.md5WithRSAEncryption ||
    oid === OIDS.sha1 ||
    oid === OIDS.sha1WithRSAEncryption ||
    oid === OIDS.ecdsaWithSHA1
  );
}

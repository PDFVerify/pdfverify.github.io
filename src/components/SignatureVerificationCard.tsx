"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import {
  SignaturePropertiesModal,
  type PropertiesModalInitialView,
} from "@/components/SignaturePropertiesModal";
import { CCA_INDIA_ROOT_URL } from "@/lib/crypto/india-cca-registry";
import {
  certBase64ToPem,
  type TrustedCertificateEntry,
} from "@/lib/crypto/trust-store";
import { formatFileSize, formatPdfDate } from "@/lib/format";
import type {
  CertificateTrustStatus,
  CertificateValidityStatus,
  SignatureVerificationStatus,
  VerifiedSignatureResult,
} from "@/types/signature";

interface SignatureVerificationCardProps {
  result: VerifiedSignatureResult;
  trustedEntries?: TrustedCertificateEntry[];
  onTrustCertificate?: (entry: TrustedCertificateEntry) => void;
  onRemoveTrustedCertificate?: (sha256Fingerprint: string) => void;
  onValidateSignature?: () => Promise<void> | void;
  isValidating?: boolean;
}

function getStatusMeta(
  status: SignatureVerificationStatus,
  trustStatus: CertificateTrustStatus,
) {
  if (status === "valid" && trustStatus === "trusted-local") {
    return {
      label: "✓ Valid & Trusted",
      badgeClass:
        "bg-emerald-600 text-white ring-1 ring-inset ring-emerald-700",
      borderClass: "border-emerald-300 bg-emerald-50/60",
      icon: CheckCircle2,
      iconClass: "text-emerald-600",
    };
  }
  switch (status) {
    case "valid":
      return {
        label: "✓ Valid",
        badgeClass:
          "bg-emerald-600 text-white ring-1 ring-inset ring-emerald-700",
        borderClass: "border-emerald-300 bg-emerald-50/50",
        icon: ShieldCheck,
        iconClass: "text-emerald-600",
      };
    case "valid-modified":
      return {
        label: "Valid • Modified After",
        badgeClass:
          "bg-amber-50 text-amber-800 ring-1 ring-inset ring-amber-200",
        borderClass: "border-amber-200 bg-amber-50/40",
        icon: ShieldAlert,
        iconClass: "text-amber-600",
      };
    case "invalid":
      return {
        label: "Invalid",
        badgeClass: "bg-red-50 text-red-800 ring-1 ring-inset ring-red-200",
        borderClass: "border-red-200 bg-red-50/40",
        icon: ShieldX,
        iconClass: "text-red-600",
      };
    case "unsupported":
      return {
        label: "Unsupported",
        badgeClass:
          "bg-slate-100 text-slate-700 ring-1 ring-inset ring-slate-200",
        borderClass: "border-slate-200 bg-slate-50/60",
        icon: HelpCircle,
        iconClass: "text-slate-500",
      };
    case "error":
    default:
      return {
        label: "Error",
        badgeClass:
          "bg-amber-50 text-amber-800 ring-1 ring-inset ring-amber-200",
        borderClass: "border-amber-200 bg-amber-50/40",
        icon: AlertTriangle,
        iconClass: "text-amber-600",
      };
  }
}

function formatValidityLabel(status: CertificateValidityStatus): {
  label: string;
  className: string;
} {
  switch (status) {
    case "valid":
      return { label: "Valid dates", className: "text-emerald-700" };
    case "expired":
      return { label: "Expired", className: "text-red-700 font-semibold" };
    case "not-yet-valid":
      return { label: "Not yet valid", className: "text-amber-700 font-semibold" };
    default:
      return { label: "Unknown", className: "text-slate-500" };
  }
}

function formatTrustLabel(status: CertificateTrustStatus): string {
  switch (status) {
    case "trusted-local":
      return "✓ Trusted (Local Store)";
    case "self-signed":
      return "Self-signed certificate";
    case "chain-valid-untrusted-root":
      return "Chain links valid (root unverified)";
    case "chain-invalid":
      return "Chain signature invalid";
    case "chain-incomplete":
      return "Incomplete embedded chain";
    case "missing":
    default:
      return "Certificate missing";
  }
}

function formatIsoDate(iso: string | null): string {
  if (!iso) {
    return "Not provided";
  }
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(date);
}

export function SignatureVerificationCard({
  result,
  trustedEntries = [],
  onTrustCertificate,
  onRemoveTrustedCertificate,
  onValidateSignature,
  isValidating = false,
}: SignatureVerificationCardProps) {
  const [expanded, setExpanded] = useState(result.status === "invalid");
  const [copiedFingerprint, setCopiedFingerprint] = useState(false);
  const [propertiesModalOpen, setPropertiesModalOpen] = useState(false);
  const [propertiesInitialView, setPropertiesInitialView] =
    useState<PropertiesModalInitialView>("properties");
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number } | null>(
    null,
  );

  const meta = getStatusMeta(result.status, result.certificateChain.status);
  const StatusIcon = meta.icon;
  const cert = result.signerCertificate;

  // Prefer trusting the highest CA link when a chain exists; otherwise trust the leaf signer cert.
  const anchorLink =
    result.certificateChain.links.length > 0
      ? result.certificateChain.links[result.certificateChain.links.length - 1]
      : null;

  const canTrustLocally = Boolean(
    anchorLink?.certDerBase64 &&
      (result.status === "valid" || result.status === "valid-modified") &&
      (result.certificateChain.status === "self-signed" ||
        result.certificateChain.status === "chain-valid-untrusted-root"),
  );

  const handleExportAnchorPem = () => {
    if (!anchorLink?.certDerBase64) {
      return;
    }
    const pem = certBase64ToPem(anchorLink.certDerBase64);
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${anchorLink.subject.replace(/[^a-zA-Z0-9_-]+/g, "_")}.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleCopyFingerprint = async () => {
    if (!cert?.sha256Fingerprint) {
      return;
    }
    try {
      await navigator.clipboard.writeText(cert.sha256Fingerprint);
      setCopiedFingerprint(true);
      setTimeout(() => setCopiedFingerprint(false), 1800);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  const digestLabel =
    result.digestCheck.status === "match"
      ? "Match"
      : result.digestCheck.status === "mismatch"
        ? "Mismatch"
        : result.digestCheck.status === "unsupported"
          ? "Unsupported"
          : "Missing";

  const cryptoLabel =
    result.cryptoCheck.status === "valid"
      ? "Verified"
      : result.cryptoCheck.status === "invalid"
        ? "Failed"
        : result.cryptoCheck.status === "missing-cert"
          ? "No Cert"
          : result.cryptoCheck.status === "unsupported"
            ? "Unsupported"
            : "Error";

  const coverageLabel =
    result.byteRangeCheck.coversWholeDocument === true
      ? "Whole file"
      : result.byteRangeCheck.modificationsAfterSignature &&
          result.byteRangeCheck.modificationsAfterSignature > 0
        ? `+${result.byteRangeCheck.modificationsAfterSignature} update${result.byteRangeCheck.modificationsAfterSignature === 1 ? "" : "s"}`
        : result.byteRangeCheck.valid
          ? "Partial"
          : "Invalid";

  return (
    <li
      onContextMenu={(event) => {
        event.preventDefault();
        setContextMenu({ x: event.clientX, y: event.clientY });
      }}
      className={`relative rounded-xl border p-3.5 text-xs ${meta.borderClass}`}
      title="Right-click for Signature Properties, Certificate Viewer, or Validate Signature"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-start gap-2">
          <StatusIcon
            className={`mt-0.5 h-4 w-4 shrink-0 ${meta.iconClass}`}
            aria-hidden="true"
          />
          <div className="min-w-0">
            <p className="break-all font-semibold text-slate-900">
              {result.fieldName}
            </p>
            <p className="mt-0.5 text-[11px] leading-4 text-slate-600">
              {cert?.subject.commonName ?? cert?.subject.organization ?? result.summary}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <span
            className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${meta.badgeClass}`}
          >
            {meta.label}
          </span>
          {result.pageNumber !== null ? (
            <span className="rounded bg-white px-1.5 py-0.5 text-[10px] font-medium text-slate-600 ring-1 ring-inset ring-slate-200">
              p. {result.pageNumber}
            </span>
          ) : null}
        </div>
      </div>

      {/* Quick summary pills */}
      <div className="mt-3 grid grid-cols-3 gap-1.5">
        <div className="rounded-lg bg-white/90 px-2 py-1.5 ring-1 ring-inset ring-slate-200/80">
          <p className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
            Digest
          </p>
          <p
            className={`mt-0.5 text-[11px] font-semibold ${
              result.digestCheck.status === "match"
                ? "text-emerald-700"
                : result.digestCheck.status === "mismatch"
                  ? "text-red-700"
                  : "text-slate-700"
            }`}
          >
            {digestLabel}
          </p>
        </div>

        <div className="rounded-lg bg-white/90 px-2 py-1.5 ring-1 ring-inset ring-slate-200/80">
          <p className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
            CMS Sig
          </p>
          <p
            className={`mt-0.5 text-[11px] font-semibold ${
              result.cryptoCheck.status === "valid"
                ? "text-emerald-700"
                : result.cryptoCheck.status === "invalid"
                  ? "text-red-700"
                  : "text-slate-700"
            }`}
          >
            {cryptoLabel}
          </p>
        </div>

        <div className="rounded-lg bg-white/90 px-2 py-1.5 ring-1 ring-inset ring-slate-200/80">
          <p className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
            Coverage
          </p>
          <p
            className={`mt-0.5 text-[11px] font-semibold ${
              result.byteRangeCheck.coversWholeDocument === true
                ? "text-emerald-700"
                : !result.byteRangeCheck.valid
                  ? "text-red-700"
                  : "text-amber-700"
            }`}
          >
            {coverageLabel}
          </p>
        </div>
      </div>

      {/* Inline status summary & India CCA marker */}
      {result.indiaCcaIssuer ? (
        <div className="mt-2 flex items-center justify-between gap-2 rounded-lg border border-blue-200 bg-blue-50/70 px-2.5 py-1.5 text-[10.5px] text-blue-900">
          <span className="font-semibold">
            India CCA hierarchy detected: {result.indiaCcaIssuer}
          </span>
          <a
            href={CCA_INDIA_ROOT_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="shrink-0 font-medium text-blue-700 underline hover:text-blue-800"
          >
            cca.gov.in
          </a>
        </div>
      ) : null}

      <p className="mt-2.5 text-[11px] leading-4 text-slate-700">
        {result.summary}
      </p>

      {result.weakAlgorithmWarnings.length > 0 ? (
        <div className="mt-2 rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1.5 text-[11px] text-amber-900">
          {result.weakAlgorithmWarnings.map((w) => (
            <p key={w}>{w}</p>
          ))}
        </div>
      ) : null}

      {result.errors.length > 0 ? (
        <div className="mt-2 rounded-lg border border-red-200 bg-red-50 px-2.5 py-1.5 text-[11px] text-red-800">
          {result.errors.map((e) => (
            <p key={e}>{e}</p>
          ))}
        </div>
      ) : null}

      {/* Signature Properties trigger (keeps manual Trust Store management optional) */}
      <div className="mt-2.5 flex flex-wrap gap-1.5">
        <button
          type="button"
          onClick={() => {
            setPropertiesInitialView("properties");
            setPropertiesModalOpen(true);
          }}
          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-slate-800 hover:bg-slate-50"
        >
          {result.status === "valid" ? (
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
          ) : (
            <HelpCircle className="h-3.5 w-3.5 text-amber-600" aria-hidden="true" />
          )}
          Signature Properties…
        </button>

        {canTrustLocally && anchorLink ? (
          <button
            type="button"
            onClick={handleExportAnchorPem}
            className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-[11px] font-medium text-slate-700 hover:bg-slate-50"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            Export .pem
          </button>
        ) : null}
      </div>

      {/* Right-click context menu matching Signature Panel workflow */}
      {contextMenu ? (
        <>
          <div
            className="fixed inset-0 z-40"
            onClick={() => setContextMenu(null)}
            onContextMenu={(e) => {
              e.preventDefault();
              setContextMenu(null);
            }}
          />
          <div
            role="menu"
            style={{ top: contextMenu.y, left: contextMenu.x }}
            className="fixed z-50 w-56 rounded-xl border border-slate-200 bg-white py-1.5 shadow-xl"
          >
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setContextMenu(null);
                setPropertiesInitialView("properties");
                setPropertiesModalOpen(true);
              }}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-800 hover:bg-slate-100"
            >
              Show Signature Properties…
            </button>
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setContextMenu(null);
                setPropertiesInitialView("certificate");
                setPropertiesModalOpen(true);
              }}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-800 hover:bg-slate-100"
            >
              Show Signer&apos;s Certificate…
            </button>
            <div className="my-1 border-t border-slate-100" />
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setContextMenu(null);
                void onValidateSignature?.();
              }}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-semibold text-emerald-700 hover:bg-emerald-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
              Validate Signature
            </button>
          </div>
        </>
      ) : null}

      {propertiesModalOpen ? (
        <SignaturePropertiesModal
          key={`${result.fieldId}-${propertiesInitialView}`}
          isOpen={propertiesModalOpen}
          initialView={propertiesInitialView}
          onClose={() => setPropertiesModalOpen(false)}
          result={result}
          trustedEntries={trustedEntries}
          onSaveTrustedCertificate={(entry) => onTrustCertificate?.(entry)}
          onRemoveTrustedCertificate={(fp) => onRemoveTrustedCertificate?.(fp)}
          onValidateSignature={() => onValidateSignature?.()}
          isValidating={isValidating}
        />
      ) : null}

      {/* Expand/collapse technical details */}
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="mt-2.5 inline-flex w-full items-center justify-between rounded-lg bg-white/80 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 ring-1 ring-inset ring-slate-200 transition-colors hover:bg-white"
        aria-expanded={expanded}
      >
        <span>{expanded ? "Hide technical details" : "Show certificate & ByteRange details"}</span>
        {expanded ? (
          <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
        ) : (
          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
        )}
      </button>

      {expanded ? (
        <div className="mt-3 space-y-3 border-t border-slate-200/80 pt-3 text-[11px]">
          {/* Signer Certificate */}
          {cert ? (
            <div className="rounded-lg bg-white p-2.5 ring-1 ring-inset ring-slate-200/80">
              <p className="font-semibold text-slate-900">Signer Certificate</p>
              <dl className="mt-1.5 space-y-1">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Subject</dt>
                  <dd className="break-words text-right font-medium text-slate-800">
                    {cert.subject.formatted || "Unknown"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Issuer</dt>
                  <dd className="break-words text-right text-slate-800">
                    {cert.issuer.formatted || "Unknown"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Serial</dt>
                  <dd className="break-all text-right font-mono text-[10px] text-slate-700">
                    {cert.serialNumberHex}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Valid From</dt>
                  <dd className="text-right text-slate-800">
                    {formatIsoDate(cert.notBefore)}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Valid To</dt>
                  <dd className="text-right text-slate-800">
                    {formatIsoDate(cert.notAfter)}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Cert Status</dt>
                  <dd className={formatValidityLabel(cert.validityStatus).className}>
                    {formatValidityLabel(cert.validityStatus).label}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Public Key</dt>
                  <dd className="text-right text-slate-800">
                    {cert.publicKeyAlgorithm}
                    {cert.publicKeyDetails ? ` (${cert.publicKeyDetails})` : ""}
                  </dd>
                </div>
                {cert.keyUsages.length > 0 ? (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">Key Usage</dt>
                    <dd className="text-right text-slate-800">
                      {cert.keyUsages.join(", ")}
                    </dd>
                  </div>
                ) : null}
                {cert.subjectAltNames.length > 0 ? (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500">SAN</dt>
                    <dd className="break-all text-right text-slate-800">
                      {cert.subjectAltNames.join(", ")}
                    </dd>
                  </div>
                ) : null}
              </dl>

              <div className="mt-2 border-t border-slate-100 pt-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-medium uppercase tracking-wide text-slate-400">
                    SHA-256 Fingerprint
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyFingerprint}
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium text-blue-700 hover:bg-blue-50"
                  >
                    {copiedFingerprint ? (
                      <>
                        <Check className="h-3 w-3" aria-hidden="true" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
                <p className="mt-1 break-all rounded bg-slate-50 p-1.5 font-mono text-[9.5px] leading-4 text-slate-700">
                  {cert.sha256Fingerprint}
                </p>
              </div>
            </div>
          ) : null}

          {/* Trust & Certificate Chain */}
          <div className="rounded-lg bg-white p-2.5 ring-1 ring-inset ring-slate-200/80">
            <div className="flex items-center justify-between gap-2">
              <p className="font-semibold text-slate-900">Certificate Chain</p>
              <span
                className={`text-[10px] font-medium ${
                  result.certificateChain.status === "trusted-local"
                    ? "text-emerald-700"
                    : "text-amber-700"
                }`}
              >
                {formatTrustLabel(result.certificateChain.status)}
              </span>
            </div>
            <p className="mt-1 leading-4 text-slate-600">
              {result.certificateChain.detail}
            </p>
            {result.certificateChain.links.length > 0 ? (
              <ul className="mt-2 space-y-1.5 border-t border-slate-100 pt-2">
                {result.certificateChain.links.map((link, idx) => (
                  <li
                    key={`${link.sha256Fingerprint}-${idx}`}
                    className="flex items-center justify-between gap-2 text-[10.5px]"
                  >
                    <span className="truncate text-slate-800">
                      {idx === 0 ? "Leaf: " : `CA ${idx}: `}
                      <strong className="font-medium">{link.subject}</strong>
                    </span>
                    <span
                      className={`shrink-0 font-medium ${
                        link.signatureValid === true
                          ? "text-emerald-700"
                          : link.signatureValid === false
                            ? "text-red-700"
                            : "text-slate-500"
                      }`}
                    >
                      {link.signatureValid === true
                        ? link.isSelfSigned
                          ? "Self-sig OK"
                          : "Sig OK"
                        : link.signatureValid === false
                          ? "Sig Invalid"
                          : "Unchecked"}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          {/* Cryptographic & ByteRange checks */}
          <div className="rounded-lg bg-white p-2.5 ring-1 ring-inset ring-slate-200/80">
            <p className="font-semibold text-slate-900">Integrity & Signing Data</p>
            <dl className="mt-1.5 space-y-1">
              {result.subFilter ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">SubFilter</dt>
                  <dd className="break-all text-right font-mono text-[10px] text-slate-700">
                    {result.subFilter}
                  </dd>
                </div>
              ) : null}
              {result.digestAlgorithm ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Digest Alg</dt>
                  <dd className="text-right text-slate-800">
                    {result.digestAlgorithm}
                  </dd>
                </div>
              ) : null}
              {result.signatureAlgorithm ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Signature Alg</dt>
                  <dd className="text-right text-slate-800">
                    {result.signatureAlgorithm}
                  </dd>
                </div>
              ) : null}
              {result.byteRangeCheck.byteRange ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">ByteRange</dt>
                  <dd className="break-all text-right font-mono text-[10px] text-slate-700">
                    [{result.byteRangeCheck.byteRange.join(", ")}]
                  </dd>
                </div>
              ) : null}
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Signed Bytes</dt>
                <dd className="text-right text-slate-800">
                  {formatFileSize(result.byteRangeCheck.signedBytesLength)}
                </dd>
              </div>
              {result.signingTime.cmsSigningTime ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">CMS Time</dt>
                  <dd className="text-right text-slate-800">
                    {formatIsoDate(result.signingTime.cmsSigningTime)}
                  </dd>
                </div>
              ) : null}
              {result.signingTime.declared ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">PDF /M Time</dt>
                  <dd className="text-right text-slate-800">
                    {formatPdfDate(result.signingTime.declared)}
                  </dd>
                </div>
              ) : null}
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">Timestamp</dt>
                <dd className="text-right text-slate-700">
                  {result.signingTime.timestampToken.present
                    ? "RFC 3161 token present"
                    : "None"}
                </dd>
              </div>
            </dl>

            <p className="mt-2 border-t border-slate-100 pt-2 text-[10.5px] leading-4 text-slate-600">
              {result.digestCheck.detail}
            </p>
            <p className="mt-1 text-[10.5px] leading-4 text-slate-600">
              {result.cryptoCheck.detail}
            </p>
          </div>

          {result.warnings.length > 0 || result.byteRangeCheck.issues.length > 0 ? (
            <div className="rounded-lg border border-amber-200 bg-amber-50/80 p-2.5 text-[10.5px] text-amber-900">
              <p className="font-semibold">Notes</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-4">
                {[...result.byteRangeCheck.issues, ...result.warnings].map(
                  (note) => (
                    <li key={note}>{note}</li>
                  ),
                )}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

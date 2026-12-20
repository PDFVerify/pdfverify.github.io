"use client";

import { useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  Download,
  HelpCircle,
  KeyRound,
  Loader2,
  ShieldCheck,
  ShieldX,
  Trash2,
  X,
} from "lucide-react";
import {
  certBase64ToPem,
  type CertificateTrustFlags,
  type TrustedCertificateEntry,
} from "@/lib/crypto/trust-store";
import { formatFileSize, formatPdfDate } from "@/lib/format";
import type {
  CertificateChainLink,
  VerifiedSignatureResult,
} from "@/types/signature";

export type PropertiesModalInitialView = "properties" | "certificate";
type CertTab = "summary" | "details" | "trust";

interface SignaturePropertiesModalProps {
  isOpen: boolean;
  initialView?: PropertiesModalInitialView;
  onClose: () => void;
  result: VerifiedSignatureResult;
  trustedEntries: TrustedCertificateEntry[];
  onSaveTrustedCertificate: (entry: TrustedCertificateEntry) => void;
  onRemoveTrustedCertificate: (sha256Fingerprint: string) => void;
  onValidateSignature: () => Promise<void> | void;
  isValidating?: boolean;
}

function formatDate(iso: string | null): string {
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

export function SignaturePropertiesModal({
  isOpen,
  initialView = "properties",
  onClose,
  result,
  trustedEntries,
  onSaveTrustedCertificate,
  onRemoveTrustedCertificate,
  onValidateSignature,
  isValidating = false,
}: SignaturePropertiesModalProps) {
  const links = result.certificateChain.links;
  const [view, setView] = useState<PropertiesModalInitialView>(initialView);
  const [selectedLinkIdx, setSelectedLinkIdx] = useState(
    Math.max(0, links.length - 1),
  );
  const [certTab, setCertTab] = useState<CertTab>(
    initialView === "certificate" ? "trust" : "summary",
  );
  const [showAddTrustDialog, setShowAddTrustDialog] = useState(false);
  const [trustFlags, setTrustFlags] = useState<CertificateTrustFlags>({
    trustedRoot: true,
    signingDocuments: true,
    certifiedDocuments: true,
  });
  const [justAddedMessage, setJustAddedMessage] = useState<string | null>(null);

  if (!isOpen) {
    return null;
  }

  const selectedLink: CertificateChainLink | null =
    links[Math.min(selectedLinkIdx, Math.max(0, links.length - 1))] ?? null;

  const existingTrustEntry = selectedLink
    ? trustedEntries.find(
        (item) => item.sha256Fingerprint === selectedLink.sha256Fingerprint,
      ) ?? null
    : null;

  const isTrustedValid =
    result.status === "valid" &&
    result.certificateChain.status === "trusted-local";
  const isInvalid = result.status === "invalid";
  const isModified = result.status === "valid-modified";
  const isUnknownValidity =
    (result.status === "valid" || result.status === "valid-modified") &&
    result.certificateChain.status !== "trusted-local";

  const handleOpenAddTrust = () => {
    setJustAddedMessage(null);
    setTrustFlags(
      existingTrustEntry?.trustFlags ?? {
        trustedRoot: true,
        signingDocuments: true,
        certifiedDocuments: true,
      },
    );
    setShowAddTrustDialog(true);
  };

  const handleConfirmAddTrust = () => {
    if (!selectedLink?.certDerBase64) {
      return;
    }
    onSaveTrustedCertificate({
      sha256Fingerprint: selectedLink.sha256Fingerprint,
      commonName: selectedLink.subject,
      subjectFormatted: selectedLink.subject,
      issuerFormatted: selectedLink.issuer,
      notAfter: null,
      certDerBase64: selectedLink.certDerBase64,
      addedAt: new Date().toISOString(),
      trustFlags,
    });
    setShowAddTrustDialog(false);
    setJustAddedMessage(
      trustFlags.trustedRoot
        ? `"${selectedLink.subject}" added as a trusted root. Click "Validate Signature" below to switch ? to ✓.`
        : `"${selectedLink.subject}" saved to Trusted Certificates.`,
    );
  };

  const handleExportPem = () => {
    if (!selectedLink?.certDerBase64) {
      return;
    }
    const pem = certBase64ToPem(selectedLink.certDerBase64);
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${selectedLink.subject.replace(/[^a-zA-Z0-9_-]+/g, "_")}.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleValidateClick = async () => {
    setJustAddedMessage(null);
    await onValidateSignature();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sig-props-modal-title"
    >
      <div className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl">
        {/* Top bar */}
        <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            {view === "certificate" ? (
              <button
                type="button"
                onClick={() => {
                  setShowAddTrustDialog(false);
                  setView("properties");
                }}
                aria-label="Back to signature properties"
                className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800"
              >
                <ArrowLeft className="h-4 w-4" aria-hidden="true" />
              </button>
            ) : null}
            <div>
              <h2
                id="sig-props-modal-title"
                className="text-base font-semibold text-slate-900"
              >
                {view === "properties"
                  ? "Signature Properties"
                  : "Certificate Viewer"}
              </h2>
              <p className="text-xs text-slate-500">
                {result.fieldName}
                {result.pageNumber !== null ? ` • Page ${result.pageNumber}` : ""}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close signature properties"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {view === "properties" ? (
          <div className="space-y-4 p-6">
            {/* Status Banner */}
            <div
              className={`flex items-start gap-3 rounded-xl border p-4 ${
                isInvalid
                  ? "border-red-200 bg-red-50 text-red-900"
                  : isTrustedValid
                    ? "border-emerald-200 bg-emerald-50 text-emerald-900"
                    : "border-amber-200 bg-amber-50 text-amber-900"
              }`}
            >
              {isInvalid ? (
                <ShieldX
                  className="mt-0.5 h-6 w-6 shrink-0 text-red-600"
                  aria-hidden="true"
                />
              ) : isTrustedValid ? (
                <CheckCircle2
                  className="mt-0.5 h-6 w-6 shrink-0 text-emerald-600"
                  aria-hidden="true"
                />
              ) : (
                <HelpCircle
                  className="mt-0.5 h-6 w-6 shrink-0 text-amber-600"
                  aria-hidden="true"
                />
              )}
              <div>
                <p className="text-sm font-semibold">
                  {isInvalid
                    ? "Signature is INVALID"
                    : isTrustedValid
                      ? "Signature is VALID ✓"
                      : isModified
                        ? "Signature validity is UNKNOWN (modified after signing)"
                        : "Signature validity is UNKNOWN"}
                </p>
                <p className="mt-1 text-xs leading-5 opacity-90">
                  {isInvalid
                    ? result.summary
                    : isTrustedValid
                      ? "Document has not been modified since it was signed, and the signer's certificate chains to a trusted root in your local Trust Store."
                      : "The cryptographic signature matches the signed bytes, but the signer's certificate is not yet trusted. Click Show Signer's Certificate… → Trust → Add to Trusted Certificates…"}
                </p>
              </div>
            </div>

            {/* Summary facts */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4 text-xs">
              <p className="font-semibold text-slate-900">Summary</p>
              <dl className="mt-2.5 space-y-2">
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">Signer</dt>
                  <dd className="break-words text-right font-medium text-slate-900">
                    {result.signerCertificate?.subject.commonName ??
                      result.signerCertificate?.subject.formatted ??
                      "Unknown"}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">Issuer</dt>
                  <dd className="break-words text-right text-slate-800">
                    {result.signerCertificate?.issuer.commonName ??
                      result.signerCertificate?.issuer.formatted ??
                      "Unknown"}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">Digest Check</dt>
                  <dd
                    className={`font-semibold ${
                      result.digestCheck.status === "match"
                        ? "text-emerald-700"
                        : result.digestCheck.status === "mismatch"
                          ? "text-red-700"
                          : "text-slate-700"
                    }`}
                  >
                    {result.digestCheck.status === "match"
                      ? "Match"
                      : result.digestCheck.status === "mismatch"
                        ? "Mismatch"
                        : result.digestCheck.status}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">CMS Signature</dt>
                  <dd
                    className={`font-semibold ${
                      result.cryptoCheck.status === "valid"
                        ? "text-emerald-700"
                        : result.cryptoCheck.status === "invalid"
                          ? "text-red-700"
                          : "text-slate-700"
                    }`}
                  >
                    {result.cryptoCheck.status === "valid"
                      ? "Verified"
                      : result.cryptoCheck.status === "invalid"
                        ? "Failed"
                        : result.cryptoCheck.status}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">Coverage</dt>
                  <dd className="text-right text-slate-800">
                    {result.byteRangeCheck.coversWholeDocument === true
                      ? `Whole document (${formatFileSize(result.byteRangeCheck.signedBytesLength)})`
                      : result.byteRangeCheck.modificationsAfterSignature
                        ? `${result.byteRangeCheck.modificationsAfterSignature} incremental update(s) after signing`
                        : "Partial"}
                  </dd>
                </div>
                {result.signingTime.cmsSigningTime || result.signingTime.declared ? (
                  <div className="flex justify-between gap-3">
                    <dt className="text-slate-500">Signing Time</dt>
                    <dd className="text-right text-slate-800">
                      {result.signingTime.cmsSigningTime
                        ? formatDate(result.signingTime.cmsSigningTime)
                        : formatPdfDate(result.signingTime.declared)}
                    </dd>
                  </div>
                ) : null}
                <div className="flex justify-between gap-3">
                  <dt className="text-slate-500">Algorithms</dt>
                  <dd className="text-right font-mono text-[11px] text-slate-700">
                    {result.digestAlgorithm ?? "-"} /{" "}
                    {result.signatureAlgorithm ?? "-"}
                  </dd>
                </div>
              </dl>
            </div>

            {/* Action buttons */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                onClick={() => {
                  setCertTab("trust");
                  setView("certificate");
                }}
                disabled={links.length === 0}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5 text-blue-600" aria-hidden="true" />
                Show Signer&apos;s Certificate…
              </button>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleValidateClick()}
                  disabled={isValidating}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-60"
                >
                  {isValidating ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  ) : (
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  {isValidating ? "Validating…" : "Validate Signature"}
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="p-6">
            <div className="grid gap-4 md:grid-cols-12">
              {/* Left chain list */}
              <div className="md:col-span-4">
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Certificate Chain
                </p>
                <ul className="mt-2 space-y-1.5">
                  {links.map((link, idx) => {
                    const isSelected = idx === selectedLinkIdx;
                    const isLinkTrusted = trustedEntries.some(
                      (item) =>
                        item.sha256Fingerprint === link.sha256Fingerprint,
                    );
                    return (
                      <li key={`${link.sha256Fingerprint}-${idx}`}>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedLinkIdx(idx);
                            setShowAddTrustDialog(false);
                            setJustAddedMessage(null);
                          }}
                          className={`w-full rounded-lg border px-2.5 py-2 text-left text-xs transition-colors ${
                            isSelected
                              ? "border-blue-500 bg-blue-50 text-blue-900"
                              : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1">
                            <span className="truncate font-semibold">
                              {link.subject}
                            </span>
                            {isLinkTrusted ? (
                              <CheckCircle2
                                className="h-3.5 w-3.5 shrink-0 text-emerald-600"
                                aria-hidden="true"
                              />
                            ) : (
                              <HelpCircle
                                className="h-3.5 w-3.5 shrink-0 text-amber-500"
                                aria-hidden="true"
                              />
                            )}
                          </div>
                          <p className="mt-0.5 text-[10px] text-slate-500">
                            {idx === 0
                              ? "Signer Certificate"
                              : link.isSelfSigned
                                ? "Root CA Certificate"
                                : "Intermediate CA"}
                          </p>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>

              {/* Right tabbed viewer */}
              <div className="md:col-span-8">
                <div className="flex gap-1 border-b border-slate-200">
                  {(["summary", "details", "trust"] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => {
                        setCertTab(tab);
                        setShowAddTrustDialog(false);
                      }}
                      className={`border-b-2 px-3 py-2 text-xs font-semibold capitalize transition-colors ${
                        certTab === tab
                          ? "border-blue-600 text-blue-700"
                          : "border-transparent text-slate-500 hover:text-slate-800"
                      }`}
                    >
                      {tab}
                    </button>
                  ))}
                </div>

                {selectedLink ? (
                  <div className="mt-3 space-y-3 text-xs">
                    {certTab === "summary" ? (
                      <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-4">
                        <dl className="space-y-2">
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Issued to</dt>
                            <dd className="break-words text-right font-semibold text-slate-900">
                              {selectedLink.subject}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Issued by</dt>
                            <dd className="break-words text-right text-slate-800">
                              {selectedLink.issuer}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Trust status</dt>
                            <dd
                              className={`font-semibold ${
                                existingTrustEntry
                                  ? "text-emerald-700"
                                  : "text-amber-700"
                              }`}
                            >
                              {existingTrustEntry
                                ? "Trusted Root (Local)"
                                : "Not Trusted"}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Date validity</dt>
                            <dd className="text-right text-slate-800">
                              {selectedLink.validityStatus}
                            </dd>
                          </div>
                        </dl>
                      </div>
                    ) : null}

                    {certTab === "details" ? (
                      <div className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50/70 p-4">
                        <dl className="space-y-2">
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Serial Number</dt>
                            <dd className="break-all text-right font-mono text-[10px] text-slate-800">
                              {selectedLink.serialNumberHex}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Self-signed</dt>
                            <dd className="text-slate-800">
                              {selectedLink.isSelfSigned ? "Yes" : "No"}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-500">Certificate Authority</dt>
                            <dd className="text-slate-800">
                              {selectedLink.isCa === true
                                ? "Yes (CA)"
                                : selectedLink.isCa === false
                                  ? "No"
                                  : "Unknown"}
                            </dd>
                          </div>
                        </dl>
                        <div className="border-t border-slate-200 pt-2">
                          <p className="text-[10px] font-medium uppercase tracking-wide text-slate-500">
                            SHA-256 Fingerprint
                          </p>
                          <p className="mt-1 rounded bg-white p-2 font-mono text-[10px] leading-4 text-slate-700 ring-1 ring-inset ring-slate-200">
                            {selectedLink.sha256Fingerprint.replace(/:/g, ": ")}
                          </p>
                        </div>
                        {selectedLink.certDerBase64 ? (
                          <button
                            type="button"
                            onClick={handleExportPem}
                            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100"
                          >
                            <Download className="h-3.5 w-3.5" aria-hidden="true" />
                            Export Certificate (.pem)
                          </button>
                        ) : null}
                      </div>
                    ) : null}

                    {certTab === "trust" ? (
                      <div className="space-y-3">
                        <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
                          <div className="flex items-start justify-between gap-2">
                            <div>
                              <p className="font-semibold text-slate-900">
                                {existingTrustEntry
                                  ? "✓ This certificate is trusted locally"
                                  : "This certificate is not trusted yet"}
                              </p>
                              <p className="mt-1 text-[11px] leading-4 text-slate-600">
                                {existingTrustEntry
                                  ? "Signatures chaining to this certificate will validate as Trusted (Local) inside PDFVerify."
                                  : "Only add certificates to your trusted list if you confirm their identity and SHA-256 fingerprint."}
                              </p>
                            </div>
                          </div>

                          <div className="mt-3 flex flex-wrap gap-2">
                            <button
                              type="button"
                              onClick={handleOpenAddTrust}
                              disabled={!selectedLink.certDerBase64 || isInvalid}
                              className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50"
                            >
                              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                              {existingTrustEntry
                                ? "Edit Trust Settings…"
                                : "Add to Trusted Certificates…"}
                            </button>

                            {existingTrustEntry ? (
                              <button
                                type="button"
                                onClick={() => {
                                  onRemoveTrustedCertificate(
                                    selectedLink.sha256Fingerprint,
                                  );
                                  setShowAddTrustDialog(false);
                                  setJustAddedMessage(
                                    `"${selectedLink.subject}" removed from Trusted Certificates.`,
                                  );
                                }}
                                className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-white px-3 py-2 text-xs font-semibold text-red-700 hover:bg-red-50"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                Remove
                              </button>
                            ) : null}
                          </div>
                        </div>

                        {showAddTrustDialog ? (
                          <div className="space-y-3 rounded-xl border-2 border-blue-500 bg-blue-50/40 p-4">
                            <p className="text-xs font-semibold text-slate-900">
                              Import Contact Settings — Trusted Certificates
                            </p>
                            <p className="text-[11px] leading-4 text-slate-600">
                              Select trust options for{" "}
                              <strong className="text-slate-900">
                                {selectedLink.subject}
                              </strong>
                              :
                            </p>

                            <div className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
                              <label className="flex items-start gap-2.5 text-[11px] font-medium text-slate-800">
                                <input
                                  type="checkbox"
                                  checked={trustFlags.trustedRoot}
                                  onChange={(e) =>
                                    setTrustFlags((prev) => ({
                                      ...prev,
                                      trustedRoot: e.target.checked,
                                    }))
                                  }
                                  className="mt-0.5 h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                                />
                                <span>
                                  <strong>
                                    Use this certificate as a trusted root
                                  </strong>
                                  <span className="block text-[10px] font-normal text-slate-500">
                                    Allows valid signatures signed by or chaining
                                    to this certificate to show green ✓.
                                  </span>
                                </span>
                              </label>

                              <label className="flex items-center gap-2.5 text-[11px] text-slate-700">
                                <input
                                  type="checkbox"
                                  checked={trustFlags.signingDocuments}
                                  onChange={(e) =>
                                    setTrustFlags((prev) => ({
                                      ...prev,
                                      signingDocuments: e.target.checked,
                                    }))
                                  }
                                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                                />
                                <span>Signing documents or data</span>
                              </label>

                              <label className="flex items-center gap-2.5 text-[11px] text-slate-700">
                                <input
                                  type="checkbox"
                                  checked={trustFlags.certifiedDocuments}
                                  onChange={(e) =>
                                    setTrustFlags((prev) => ({
                                      ...prev,
                                      certifiedDocuments: e.target.checked,
                                    }))
                                  }
                                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                                />
                                <span>Certified documents</span>
                              </label>
                            </div>

                            <div className="flex justify-end gap-2">
                              <button
                                type="button"
                                onClick={() => setShowAddTrustDialog(false)}
                                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                              >
                                Cancel
                              </button>
                              <button
                                type="button"
                                onClick={handleConfirmAddTrust}
                                className="rounded-lg bg-blue-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
                              >
                                OK
                              </button>
                            </div>
                          </div>
                        ) : null}

                        {justAddedMessage ? (
                          <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-[11px] font-medium text-emerald-800">
                            {justAddedMessage}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </div>
            </div>

            {/* Bottom bar */}
            <div className="mt-5 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-4">
              <button
                type="button"
                onClick={() => {
                  setShowAddTrustDialog(false);
                  setView("properties");
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                Signature Properties
              </button>

              <div className="flex items-center gap-2">
                {isUnknownValidity || existingTrustEntry ? (
                  <button
                    type="button"
                    onClick={() => void handleValidateClick()}
                    disabled={isValidating}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-60"
                  >
                    {isValidating ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    Validate Signature
                  </button>
                ) : null}
                <button
                  type="button"
                  onClick={onClose}
                  className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

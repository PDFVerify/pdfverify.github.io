"use client";

import { useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCheck2,
  FileText,
  Info,
  Loader2,
  PenTool,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Trash2,
} from "lucide-react";
import { SignatureVerificationCard } from "@/components/SignatureVerificationCard";
import type { TrustedCertificateEntry } from "@/lib/crypto/trust-store";
import {
  DISPLAY_COPY_PAGE_SIZE_OPTIONS,
  DISPLAY_COPY_QUALITY_OPTIONS,
  isEligibleForGreenTickDisplayCopy,
  type DisplayCopyPageSize,
  type DisplayCopyQualityPreset,
} from "@/lib/display-copy-pdf";
import { formatFileSize, formatPdfDate } from "@/lib/format";
import type { PdfInspectionResult } from "@/types/pdf";
import type { DocumentSignatureVerificationReport } from "@/types/signature";

const SHOW_VALIDATION_REPORT_BUTTON = false;
const SHOW_COSIGN_BUTTON = false;

interface DocumentInfoPanelProps {
  fileName: string;
  fileSize: number;
  inspection: PdfInspectionResult;
  verification: DocumentSignatureVerificationReport | null;
  trustedEntries: TrustedCertificateEntry[];
  onOpenSignModal: () => void;
  onValidateNow: () => void;
  onDownloadDisplayCopy: (
    quality: DisplayCopyQualityPreset,
    pageSize: DisplayCopyPageSize,
  ) => void;
  onDownloadReport: () => void;
  onDownloadOriginal: () => void;
  onReplaceFile: (file: File) => void;
  onRemoveFile: () => void;
  onTrustCertificate: (entry: TrustedCertificateEntry) => void;
  onRemoveTrustedCertificate: (sha256Fingerprint: string) => void;
  isProcessing: boolean;
  isValidating?: boolean;
  isGeneratingDisplayCopy?: boolean;
  isGeneratingReport?: boolean;
}

interface MetadataRowProps {
  label: string;
  value: string | null;
}

function MetadataRow({ label, value }: MetadataRowProps) {
  return (
    <div className="grid grid-cols-3 gap-2 py-2 text-xs">
      <dt className="font-medium text-slate-500">{label}</dt>
      <dd
        className={[
          "col-span-2 break-words",
          value ? "text-slate-900" : "italic text-slate-400",
        ].join(" ")}
      >
        {value ?? "Not provided"}
      </dd>
    </div>
  );
}

export function DocumentInfoPanel({
  fileName,
  fileSize,
  inspection,
  verification,
  trustedEntries,
  onOpenSignModal,
  onValidateNow,
  onDownloadDisplayCopy,
  onDownloadReport,
  onDownloadOriginal,
  onReplaceFile,
  onRemoveFile,
  onTrustCertificate,
  onRemoveTrustedCertificate,
  isProcessing,
  isValidating = false,
  isGeneratingDisplayCopy = false,
  isGeneratingReport = false,
}: DocumentInfoPanelProps) {
  const replaceInputRef = useRef<HTMLInputElement | null>(null);
  const [displayQuality, setDisplayQuality] =
    useState<DisplayCopyQualityPreset>("high");
  const [displayPageSize, setDisplayPageSize] =
    useState<DisplayCopyPageSize>("original");
  const { metadata, signatures, pageCount, pdfVersion, warnings } = inspection;
  const uniqueWarnings = Array.from(new Set(warnings));
  const verifiedById = new Map(
    (verification?.results ?? []).map((item) => [item.fieldId, item]),
  );
  const hasSignedResults = Boolean(verification && verification.totalSignedFields > 0);
  const allValidIntegrity = Boolean(
    verification &&
      verification.totalSignedFields > 0 &&
      verification.invalidCount === 0 &&
      verification.errorCount === 0 &&
      verification.unsupportedCount === 0 &&
      verification.validModifiedCount === 0,
  );
  const allTrustedLocal = Boolean(
    allValidIntegrity &&
      verification?.results.every(
        (item) => item.certificateChain.status === "trusted-local",
      ),
  );
  const hasInvalidSignature = Boolean(verification && verification.invalidCount > 0);
  const canDownloadDisplayCopy = isEligibleForGreenTickDisplayCopy(verification);

  const handleReplaceChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (file) {
      onReplaceFile(file);
    }
  };

  return (
    <aside className="flex flex-col gap-5" aria-label="Document information">
      {/* File summary & actions */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-blue-50 text-blue-600 ring-1 ring-inset ring-blue-100">
            <FileText className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1">
            <h2
              className="truncate text-sm font-semibold text-slate-900"
              title={fileName}
            >
              {fileName}
            </h2>
            <p className="mt-0.5 text-xs text-slate-500">
              {formatFileSize(fileSize)}
              {pdfVersion ? ` • PDF ${pdfVersion}` : ""}
            </p>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3">
          <div className="rounded-xl bg-slate-50 px-3.5 py-2.5 ring-1 ring-inset ring-slate-200/70">
            <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Pages
            </p>
            <p className="mt-0.5 text-lg font-semibold text-slate-900">
              {pageCount}
            </p>
          </div>
          <div className="rounded-xl bg-slate-50 px-3.5 py-2.5 ring-1 ring-inset ring-slate-200/70">
            <p className="text-[11px] font-medium uppercase tracking-wide text-slate-500">
              Sig. Fields
            </p>
            <p className="mt-0.5 text-lg font-semibold text-slate-900">
              {signatures.detectedFieldCount}
            </p>
            <p
              className={`text-[10px] font-medium ${
                hasInvalidSignature
                  ? "text-red-700"
                  : allValidIntegrity
                    ? "text-emerald-700"
                    : "text-amber-700"
              }`}
            >
              {hasInvalidSignature
                ? `${verification?.invalidCount} invalid`
                : allValidIntegrity
                  ? `${verification?.validCount} verified`
                  : hasSignedResults
                    ? "Verified locally"
                    : "No signatures"}
            </p>
          </div>
        </div>

        <div className="mt-4 flex flex-col gap-2">
          {canDownloadDisplayCopy ? (
            <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/50 p-2.5">
              <div className="grid grid-cols-2 gap-2">
                <label className="block">
                  <span className="block text-[10px] font-semibold uppercase tracking-wide text-emerald-900">
                    Quality
                  </span>
                  <select
                    value={displayQuality}
                    onChange={(e) =>
                      setDisplayQuality(
                        e.target.value as DisplayCopyQualityPreset,
                      )
                    }
                    disabled={isProcessing || isGeneratingDisplayCopy}
                    className="mt-1 w-full rounded-md border border-emerald-200 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-800 focus:border-emerald-500 focus:outline-none"
                  >
                    {DISPLAY_COPY_QUALITY_OPTIONS.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {opt.label} ({opt.dpiLabel})
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="block text-[10px] font-semibold uppercase tracking-wide text-emerald-900">
                    Page size
                  </span>
                  <select
                    value={displayPageSize}
                    onChange={(e) =>
                      setDisplayPageSize(e.target.value as DisplayCopyPageSize)
                    }
                    disabled={isProcessing || isGeneratingDisplayCopy}
                    className="mt-1 w-full rounded-md border border-emerald-200 bg-white px-2 py-1.5 text-[11px] font-medium text-slate-800 focus:border-emerald-500 focus:outline-none"
                  >
                    {DISPLAY_COPY_PAGE_SIZE_OPTIONS.map((opt) => (
                      <option key={opt.id} value={opt.id}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <button
                type="button"
                onClick={() =>
                  onDownloadDisplayCopy(displayQuality, displayPageSize)
                }
                disabled={isProcessing || isGeneratingDisplayCopy}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm shadow-emerald-600/20 transition-colors hover:bg-emerald-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isGeneratingDisplayCopy ? (
                  <>
                    <Loader2
                      className="h-4 w-4 animate-spin"
                      aria-hidden="true"
                    />
                    Creating Green Tick PDF…
                  </>
                ) : (
                  <>
                    <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                    Download Display Copy (Green ✓)
                  </>
                )}
              </button>
            </div>
          ) : hasSignedResults ? (
            <p className="mt-2 rounded-lg border border-amber-200 bg-amber-50/80 px-3 py-2 text-[11px] leading-4 text-amber-900">
              {hasInvalidSignature
                ? "Validation failed — no green-tick display copy will be issued."
                : verification && verification.validModifiedCount > 0
                  ? "Document was modified after signing — no green-tick display copy is issued."
                  : "Signature checks could not complete — no green-tick display copy is issued."}
            </p>
          ) : null}

          {SHOW_VALIDATION_REPORT_BUTTON && hasSignedResults ? (
            <button
              type="button"
              onClick={onDownloadReport}
              disabled={isProcessing || isGeneratingReport}
              className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-2 text-xs font-semibold text-emerald-800 transition-colors hover:bg-emerald-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-600 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isGeneratingReport ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  Generating Report…
                </>
              ) : (
                <>
                  <FileCheck2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Download Validation Report (PDF)
                </>
              )}
            </button>
          ) : null}

          {!hasSignedResults || SHOW_COSIGN_BUTTON ? (
            <button
              type="button"
              onClick={onOpenSignModal}
              disabled={isProcessing || metadata.isEncrypted}
              className={`inline-flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 disabled:cursor-not-allowed disabled:opacity-50 ${
                hasSignedResults
                  ? "border border-blue-200 bg-blue-50 text-blue-700 hover:bg-blue-100"
                  : "bg-blue-600 text-white shadow-sm shadow-blue-600/20 hover:bg-blue-700"
              }`}
            >
              <PenTool className="h-4 w-4" aria-hidden="true" />
              {hasSignedResults ? "Co-Sign PDF" : "Sign PDF"}
            </button>
          ) : null}

          <button
            type="button"
            onClick={onDownloadOriginal}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            {hasSignedResults ? "Download Original Signed PDF" : "Download Current PDF"}
          </button>

          <div className="grid grid-cols-2 gap-2">
            <input
              ref={replaceInputRef}
              type="file"
              accept="application/pdf,.pdf"
              className="sr-only"
              aria-label="Replace PDF file"
              onChange={handleReplaceChange}
              disabled={isProcessing}
            />
            <button
              type="button"
              onClick={() => replaceInputRef.current?.click()}
              disabled={isProcessing}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Replace
            </button>
            <button
              type="button"
              onClick={onRemoveFile}
              disabled={isProcessing}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition-colors hover:border-red-200 hover:bg-red-50 hover:text-red-700 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Remove
            </button>
          </div>
        </div>
      </section>

      {/* Digital Signatures & Local Verification */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            {hasInvalidSignature ? (
              <ShieldX
                className="h-4 w-4 shrink-0 text-red-600"
                aria-hidden="true"
              />
            ) : allValidIntegrity ? (
              <ShieldCheck
                className="h-4 w-4 shrink-0 text-emerald-600"
                aria-hidden="true"
              />
            ) : (
              <ShieldAlert
                className="h-4 w-4 shrink-0 text-amber-600"
                aria-hidden="true"
              />
            )}
            <h3 className="text-sm font-semibold text-slate-900">
              Digital Signatures
            </h3>
          </div>
          <span
            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ring-1 ring-inset ${
              hasInvalidSignature
                ? "bg-red-50 text-red-800 ring-red-200"
                : allValidIntegrity
                  ? "bg-emerald-600 text-white ring-emerald-700"
                  : hasSignedResults
                    ? "bg-amber-50 text-amber-800 ring-amber-200"
                    : "bg-slate-100 text-slate-700 ring-slate-200"
            }`}
          >
            {hasInvalidSignature
              ? "Invalid"
              : allTrustedLocal
                ? "✓ Trusted"
                : allValidIntegrity
                  ? "✓ Valid"
                  : hasSignedResults
                    ? "Needs review"
                    : "None signed"}
          </span>
        </div>

        <div className="mt-3 rounded-xl border border-blue-100 bg-blue-50/70 p-3 text-xs leading-5 text-slate-700">
          <p className="font-semibold text-slate-900">
            Local Web Crypto verification
          </p>
          <p className="mt-0.5 text-[11px] text-slate-600">
            Checks ByteRange boundaries, message digests, CMS/PKCS#7
            signatures, and embedded certificate chains directly in your
            browser. External OS/Adobe AATL root trust and OCSP/CRL revocation
            are not checked offline.
          </p>
        </div>

        {hasSignedResults ? (
          <div className="mt-3 rounded-xl border border-slate-200 bg-slate-50/70 p-3">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-900">
                  {allValidIntegrity ? (
                    <CheckCircle2
                      className="h-3.5 w-3.5 text-emerald-600"
                      aria-hidden="true"
                    />
                  ) : null}
                  {allTrustedLocal
                    ? "Validated & Trusted Locally"
                    : allValidIntegrity
                      ? "Automatically Validated"
                      : "Local Validation Status"}
                </p>
                {verification ? (
                  <p className="mt-0.5 text-[10px] text-slate-500">
                    Checked:{" "}
                    {new Date(verification.verifiedAt).toLocaleTimeString()}
                  </p>
                ) : null}
              </div>
              <button
                type="button"
                onClick={onValidateNow}
                disabled={isValidating || isProcessing}
                className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                {isValidating ? (
                  <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                )}
                {isValidating ? "Validating…" : "Re-validate"}
              </button>
            </div>
          </div>
        ) : null}

        <div className="mt-4 flex items-center justify-between text-xs text-slate-600">
          <span>Detected signature fields</span>
          <span className="font-semibold text-slate-900">
            {signatures.detectedFieldCount}
          </span>
        </div>
        {signatures.detectedFieldCount > 0 ? (
          <div className="mt-1.5 flex items-center justify-between text-xs text-slate-600">
            <span>With signature dictionary</span>
            <span className="font-semibold text-slate-900">
              {signatures.fieldsWithSignatureDictionaryCount}
            </span>
          </div>
        ) : null}

        {signatures.fields.length > 0 ? (
          <ul className="mt-3 space-y-2.5">
            {signatures.fields.map((field) => {
              const verified = verifiedById.get(field.id);
              if (verified) {
                return (
                  <SignatureVerificationCard
                    key={field.id}
                    result={verified}
                    trustedEntries={trustedEntries}
                    onTrustCertificate={onTrustCertificate}
                    onRemoveTrustedCertificate={onRemoveTrustedCertificate}
                    onValidateSignature={onValidateNow}
                    isValidating={isValidating}
                  />
                );
              }

              return (
                <li
                  key={field.id}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="break-all font-semibold text-slate-900">
                      {field.fieldName}
                    </span>
                    {field.pageNumber !== null ? (
                      <span className="shrink-0 rounded bg-white px-1.5 py-0.5 text-[11px] font-medium text-slate-600 ring-1 ring-inset ring-slate-200">
                        p. {field.pageNumber}
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-600">
                    {field.hasSignatureDictionary
                      ? "Signature dictionary present (not verified)"
                      : "Empty / unsigned signature field detected"}
                  </p>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="mt-3 rounded-lg bg-slate-50 px-3 py-2.5 text-xs text-slate-600 ring-1 ring-inset ring-slate-200/70">
            No AcroForm signature fields were detected in{" "}
            {signatures.scannedPageCount}{" "}
            {signatures.scannedPageCount === 1 ? "page" : "pages"} scanned.
          </p>
        )}
      </section>

      {/* Document Metadata */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center gap-2">
          <Info className="h-4 w-4 text-blue-600" aria-hidden="true" />
          <h3 className="text-sm font-semibold text-slate-900">
            Document Metadata
          </h3>
        </div>

        <dl className="mt-3 divide-y divide-slate-100">
          <MetadataRow label="Title" value={metadata.title} />
          <MetadataRow label="Author" value={metadata.author} />
          <MetadataRow label="Subject" value={metadata.subject} />
          <MetadataRow label="Creator" value={metadata.creator} />
          <MetadataRow label="Producer" value={metadata.producer} />
          <MetadataRow
            label="Created"
            value={formatPdfDate(metadata.creationDate)}
          />
          <MetadataRow
            label="Modified"
            value={formatPdfDate(metadata.modificationDate)}
          />
          <MetadataRow label="PDF Version" value={pdfVersion} />
          <MetadataRow
            label="Fast Web View"
            value={metadata.isLinearized ? "Linearized" : "No"}
          />
        </dl>
      </section>

      {uniqueWarnings.length > 0 ? (
        <section className="rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 text-amber-600" aria-hidden="true" />
            Inspection notes
          </div>
          <ul className="mt-2 list-disc space-y-1 pl-5 text-amber-800">
            {uniqueWarnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </section>
      ) : null}
    </aside>
  );
}

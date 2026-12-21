"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { PDFDocumentProxy } from "pdfjs-dist/types/src/display/api";
import { AlertCircle, CheckCircle2, Lock } from "lucide-react";
import { DocumentInfoPanel } from "@/components/DocumentInfoPanel";
import { FileDropzone } from "@/components/FileDropzone";
import { Header } from "@/components/Header";
import { HowItWorksSection } from "@/components/HowItWorksSection";
import { PdfPreview } from "@/components/PdfPreview";
import { PrivacySection } from "@/components/PrivacySection";
import { SignPdfModal } from "@/components/SignPdfModal";
import { TrustStoreModal } from "@/components/TrustStoreModal";
import {
  trackEvent,
  type ValidationFailureReason,
  type ValidationOutcome,
} from "@/lib/analytics";
import { SUPPORTED_INDIA_DOCUMENTS } from "@/lib/crypto/india-cca-registry";
import {
  loadLocalTrustStore,
  mergeTrustedCertificates,
  parseTrustedStoreEntries,
  saveLocalTrustStore,
  type TrustedCertificateEntry,
} from "@/lib/crypto/trust-store";
import {
  generateDisplayCopyPdf,
  type DisplayCopyPageSize,
  type DisplayCopyQualityPreset,
} from "@/lib/display-copy-pdf";
import { getBrowserPdfLoader } from "@/lib/pdf-client";
import {
  destroyPdfDocument,
  inspectPdfDocument,
  normalizePdfInspectionError,
  openPdfDocument,
} from "@/lib/pdf-inspector";
import { verifyPdfDocumentSignatures } from "@/lib/signature-verification";
import { validatePdfFile } from "@/lib/pdf-validation";
import { generateValidationReportPdf } from "@/lib/validation-report-pdf";
import type { SelectedPdfState } from "@/types/pdf";

export function SignPdfApp() {
  const [selectedPdf, setSelectedPdf] = useState<SelectedPdfState | null>(null);
  const [pdfDocument, setPdfDocument] = useState<PDFDocumentProxy | null>(null);
  const [sessionId, setSessionId] = useState(0);
  const [isProcessing, setIsProcessing] = useState(false);
  const [processingLabel, setProcessingLabel] = useState("Validating PDF…");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSignModalOpen, setIsSignModalOpen] = useState(false);
  const [isTrustStoreOpen, setIsTrustStoreOpen] = useState(false);
  const [isValidating, setIsValidating] = useState(false);
  const [isGeneratingReport, setIsGeneratingReport] = useState(false);
  const [isGeneratingDisplayCopy, setIsGeneratingDisplayCopy] = useState(false);
  const [passwordPromptFile, setPasswordPromptFile] = useState<File | null>(null);
  const [pdfPassword, setPdfPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [trustedCerts, setTrustedCerts] = useState<TrustedCertificateEntry[]>(
    [],
  );

  const activeObjectUrlRef = useRef<string | null>(null);
  const activePdfDocRef = useRef<PDFDocumentProxy | null>(null);
  const activePasswordRef = useRef<string | undefined>(undefined);
  const requestIdRef = useRef(0);
  const trustedCertsRef = useRef<TrustedCertificateEntry[]>([]);

  useEffect(() => {
    const loaded = loadLocalTrustStore();
    if (loaded.length > 0) {
      trustedCertsRef.current = loaded;
      // Hydrate client-only localStorage Trust Store on mount without SSR mismatch.
      queueMicrotask(() => setTrustedCerts(loaded));
    }
  }, []);

  const reverifyActiveDocument = useCallback(
    async (entries: TrustedCertificateEntry[]) => {
      if (!selectedPdf) {
        return;
      }
      if (selectedPdf.inspection.signatures.fieldsWithSignatureDictionaryCount === 0) {
        return;
      }
      const parsedTrusted = await parseTrustedStoreEntries(entries);
      const originalBytes = new Uint8Array(
        await selectedPdf.file.arrayBuffer(),
      );
      const loader = await getBrowserPdfLoader();
      const isolatedDoc = await openPdfDocument(
        originalBytes,
        loader,
        activePasswordRef.current,
      );
      try {
        const verification = await verifyPdfDocumentSignatures(
          isolatedDoc,
          selectedPdf.fileSize,
          selectedPdf.inspection.signatures,
          new Date(),
          parsedTrusted,
          originalBytes,
        );
        setSelectedPdf((prev) => (prev ? { ...prev, verification } : prev));
      } finally {
        await destroyPdfDocument(isolatedDoc);
      }
    },
    [selectedPdf],
  );

  const updateTrustStore = useCallback(
    (nextEntries: TrustedCertificateEntry[]) => {
      trustedCertsRef.current = nextEntries;
      setTrustedCerts(nextEntries);
      saveLocalTrustStore(nextEntries);
      void reverifyActiveDocument(nextEntries);
    },
    [reverifyActiveDocument],
  );

  const handleTrustCertificate = useCallback(
    (entry: TrustedCertificateEntry) => {
      updateTrustStore(mergeTrustedCertificates(trustedCertsRef.current, [entry]));
    },
    [updateTrustStore],
  );

  const handleImportCertificates = useCallback(
    (incoming: TrustedCertificateEntry[]) => {
      updateTrustStore(
        mergeTrustedCertificates(trustedCertsRef.current, incoming),
      );
    },
    [updateTrustStore],
  );

  const handleRemoveTrustedCertificate = useCallback(
    (sha256Fingerprint: string) => {
      updateTrustStore(
        trustedCertsRef.current.filter(
          (item) => item.sha256Fingerprint !== sha256Fingerprint,
        ),
      );
    },
    [updateTrustStore],
  );

  const handleClearTrustStore = useCallback(() => {
    updateTrustStore([]);
  }, [updateTrustStore]);

  const releaseResources = useCallback(() => {
    if (activeObjectUrlRef.current) {
      URL.revokeObjectURL(activeObjectUrlRef.current);
      activeObjectUrlRef.current = null;
    }

    if (activePdfDocRef.current) {
      const docToDestroy = activePdfDocRef.current;
      activePdfDocRef.current = null;
      void destroyPdfDocument(docToDestroy);
    }
  }, []);

  useEffect(() => {
    return () => {
      requestIdRef.current += 1;
      releaseResources();
    };
  }, [releaseResources]);

  const handleFileSelected = useCallback(
    async (file: File, password?: string) => {
      const currentRequestId = requestIdRef.current + 1;
      requestIdRef.current = currentRequestId;

      setErrorMessage(null);
      setPasswordError(null);
      setIsProcessing(true);
      setProcessingLabel("Validating PDF header and size…");

      const validation = await validatePdfFile(file);
      if (currentRequestId !== requestIdRef.current) {
        return;
      }

      if (!validation.valid) {
        setIsProcessing(false);
        setErrorMessage(validation.error.message);
        return;
      }

      setProcessingLabel("Inspecting document locally…");

      let openedDoc: PDFDocumentProxy | null = null;
      try {
        const loader = await getBrowserPdfLoader();
        if (currentRequestId !== requestIdRef.current) {
          return;
        }

        openedDoc = await openPdfDocument(validation.bytes, loader, password);
        if (currentRequestId !== requestIdRef.current) {
          await destroyPdfDocument(openedDoc);
          return;
        }

        const inspection = await inspectPdfDocument(
          openedDoc,
          validation.pdfVersion,
        );
        if (currentRequestId !== requestIdRef.current) {
          await destroyPdfDocument(openedDoc);
          return;
        }

        let verification = null;
        if (inspection.signatures.fieldsWithSignatureDictionaryCount > 0) {
          setProcessingLabel("Verifying CMS/PKCS#7 signatures locally…");
          const parsedTrusted = await parseTrustedStoreEntries(
            trustedCertsRef.current,
          );
          verification = await verifyPdfDocumentSignatures(
            openedDoc,
            file.size,
            inspection.signatures,
            new Date(),
            parsedTrusted,
            validation.bytes,
          );
          if (currentRequestId !== requestIdRef.current) {
            await destroyPdfDocument(openedDoc);
            return;
          }
        }

        // Create download URL directly from the untouched original File bytes.
        const objectUrl = URL.createObjectURL(file);

        // Release previous resources only after the new document succeeds.
        releaseResources();
        activeObjectUrlRef.current = objectUrl;
        activePdfDocRef.current = openedDoc;
        activePasswordRef.current = password;

        setPasswordPromptFile(null);
        setPdfPassword("");
        setPasswordError(null);
        setPdfDocument(openedDoc);
        setSelectedPdf({
          file,
          fileName: file.name,
          fileSize: file.size,
          objectUrl,
          inspection,
          verification,
        });
        setSessionId((prev) => prev + 1);

        // Anonymous usage events only (no filename, password, content, or signer info).
        trackEvent({
          event: "pdf_uploaded",
          page_count: inspection.pageCount,
          has_signatures:
            inspection.signatures.fieldsWithSignatureDictionaryCount > 0,
          is_password_protected: Boolean(password),
        });
        const validationStatus: ValidationOutcome = !verification
          ? "unsigned"
          : verification.invalidCount > 0
            ? "invalid"
            : verification.validModifiedCount > 0
              ? "modified"
              : verification.errorCount > 0
                ? "error"
                : verification.unsupportedCount > 0
                  ? "unsupported"
                  : verification.validCount > 0
                    ? "valid"
                    : "unsigned";
        const primaryResult =
          verification?.results.find((r) => r.status === "invalid") ??
          verification?.results.find((r) => r.status === "unsupported") ??
          verification?.results.find((r) => r.status === "error") ??
          verification?.results.find((r) => r.status === "valid-modified") ??
          verification?.results[0];

        let failureReason: ValidationFailureReason = "none";
        if (primaryResult && primaryResult.status !== "valid") {
          if (primaryResult.summary.includes("Web Crypto API requires HTTPS")) {
            failureReason = "webcrypto_unavailable";
          } else if (primaryResult.status === "valid-modified") {
            failureReason = "modified_after_signing";
          } else if (primaryResult.status === "unsupported") {
            failureReason =
              primaryResult.digestCheck.status === "unsupported" ||
              primaryResult.cryptoCheck.status === "unsupported"
                ? "unsupported_algorithm"
                : "unsupported_subfilter";
          } else if (!primaryResult.byteRangeCheck.valid) {
            failureReason = "bad_byterange";
          } else if (primaryResult.digestCheck.status === "mismatch") {
            failureReason = "digest_mismatch";
          } else if (primaryResult.cryptoCheck.status === "invalid") {
            failureReason = "invalid_cms_signature";
          } else if (primaryResult.certificateChain.status === "chain-invalid") {
            failureReason = "invalid_chain";
          } else if (primaryResult.cryptoCheck.status === "missing-cert") {
            failureReason = "missing_cert";
          } else {
            failureReason = "malformed_cms";
          }
        }

        trackEvent({
          event: "pdf_validated",
          validation_status: validationStatus,
          signed_field_count: verification?.totalSignedFields ?? 0,
          failure_reason: failureReason,
          digest_algorithm: primaryResult?.digestAlgorithm ?? "unknown",
          signature_algorithm: primaryResult?.signatureAlgorithm ?? "unknown",
          sub_filter: primaryResult?.subFilter ?? "unknown",
        });
      } catch (error) {
        if (openedDoc) {
          await destroyPdfDocument(openedDoc);
        }
        if (currentRequestId !== requestIdRef.current) {
          return;
        }
        const normalized = normalizePdfInspectionError(error);
        if (normalized.code === "PASSWORD_REQUIRED") {
          setPasswordPromptFile(file);
          setPasswordError(password ? normalized.message : null);
          setErrorMessage(null);
        } else {
          setErrorMessage(normalized.message);
        }
      } finally {
        if (currentRequestId === requestIdRef.current) {
          setIsProcessing(false);
        }
      }
    },
    [releaseResources],
  );

  const handleRemoveFile = useCallback(() => {
    requestIdRef.current += 1;
    releaseResources();
    activePasswordRef.current = undefined;
    setSelectedPdf(null);
    setPdfDocument(null);
    setErrorMessage(null);
    setIsProcessing(false);
    setIsSignModalOpen(false);
  }, [releaseResources]);

  const handleLoadSignedPdf = useCallback(
    (signedBytes: Uint8Array, fileName: string) => {
      const copy = new Uint8Array(signedBytes.byteLength);
      copy.set(signedBytes);
      const signedFile = new File([copy.buffer], fileName, {
        type: "application/pdf",
      });
      void handleFileSelected(signedFile);
    },
    [handleFileSelected],
  );

  const handleValidateNow = useCallback(async () => {
    setIsValidating(true);
    try {
      await reverifyActiveDocument(trustedCertsRef.current);
    } finally {
      setIsValidating(false);
    }
  }, [reverifyActiveDocument]);

  const handleDownloadReport = useCallback(async () => {
    if (!selectedPdf || !selectedPdf.verification) {
      return;
    }
    setIsGeneratingReport(true);
    try {
      const pdfBytes = new Uint8Array(await selectedPdf.file.arrayBuffer());
      const report = await generateValidationReportPdf({
        fileName: selectedPdf.fileName,
        fileSize: selectedPdf.fileSize,
        pdfBytes,
        inspection: selectedPdf.inspection,
        verification: selectedPdf.verification,
      });
      const copy = new Uint8Array(report.bytes.byteLength);
      copy.set(report.bytes);
      const blob = new Blob([copy.buffer], { type: "application/pdf" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = report.fileName;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      trackEvent({
        event: "pdf_downloaded",
        download_type: "validation_report",
      });
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setErrorMessage(`Could not generate validation report PDF: ${msg}`);
    } finally {
      setIsGeneratingReport(false);
    }
  }, [selectedPdf]);

  const handleDownloadDisplayCopy = useCallback(
    async (
      quality: DisplayCopyQualityPreset,
      pageSize: DisplayCopyPageSize,
    ) => {
      if (!selectedPdf || !selectedPdf.verification) {
        return;
      }
      setIsGeneratingDisplayCopy(true);
      setErrorMessage(null);
      let isolatedDoc: PDFDocumentProxy | null = null;
      try {
        const originalBytes = new Uint8Array(
          await selectedPdf.file.arrayBuffer(),
        );
        // Open an isolated PDF.js document instance so display-copy rendering
        // can never collide with a destroyed, HMR-reloaded, or preview-cleaned proxy.
        const loader = await getBrowserPdfLoader();
        isolatedDoc = await openPdfDocument(
          originalBytes,
          loader,
          activePasswordRef.current,
        );
        const result = await generateDisplayCopyPdf({
          pdfDocument: isolatedDoc,
          originalFileName: selectedPdf.fileName,
          originalBytes,
          verification: selectedPdf.verification,
          quality,
          pageSize,
        });
        const copy = new Uint8Array(result.bytes.byteLength);
        copy.set(result.bytes);
        const blob = new Blob([copy.buffer], { type: "application/pdf" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = result.fileName;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        trackEvent({
          event: "pdf_downloaded",
          download_type: "display_copy",
          quality,
          page_size: pageSize,
        });
      } catch (error) {
        console.error("[PDFVerify display-copy]", error);
        const msg = error instanceof Error ? error.message : String(error);
        setErrorMessage(`Could not create green-tick display copy: ${msg}`);
      } finally {
        if (isolatedDoc) {
          await destroyPdfDocument(isolatedDoc);
        }
        setIsGeneratingDisplayCopy(false);
      }
    },
    [selectedPdf],
  );

  const handleDownloadOriginal = useCallback(() => {
    if (!selectedPdf) {
      return;
    }

    const link = document.createElement("a");
    link.href = selectedPdf.objectUrl;
    link.download = selectedPdf.fileName || "document.pdf";
    document.body.appendChild(link);
    link.click();
    link.remove();
    trackEvent({
      event: "pdf_downloaded",
      download_type: "original",
    });
  }, [selectedPdf]);

  return (
    <div className="flex min-h-screen flex-col bg-slate-50">
      <Header
        trustedCertCount={trustedCerts.length}
        onOpenTrustStore={() => setIsTrustStoreOpen(true)}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-10 sm:px-6 sm:py-12 lg:px-8">
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-3 inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-800">
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>India CCA Trust Hierarchy • 100% Browser-Local</span>
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-slate-900 sm:text-4xl">
            Validate Indian government PDF signatures
          </h1>
          <p className="mt-3 text-base text-slate-600 sm:text-lg">
            PDFVerify checks the digital signature on e-Aadhaar, e-District
            certificates from Tamil Nadu and every other state, DigiLocker
            documents and PAN e-cards against India&apos;s official CCA trust
            hierarchy — then gives you a display copy with a permanent green
            tick that is visible on any computer or printout.
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            {SUPPORTED_INDIA_DOCUMENTS.map((docLabel) => (
              <span
                key={docLabel}
                className="rounded-full border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600"
              >
                {docLabel}
              </span>
            ))}
          </div>
        </div>

        {passwordPromptFile ? (
          <div className="mx-auto mt-8 max-w-md rounded-2xl border border-amber-200 bg-white p-6 shadow-sm">
            <div className="flex items-start gap-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-amber-50 text-amber-600 ring-1 ring-inset ring-amber-200">
                <Lock className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Password required
                </h2>
                <p className="mt-0.5 text-xs text-slate-600">
                  <strong className="font-medium text-slate-800">
                    {passwordPromptFile.name}
                  </strong>{" "}
                  is password-protected (common for e-Aadhaar and PAN e-cards).
                  Unlocked locally — never uploaded.
                </p>
              </div>
            </div>

            {passwordError ? (
              <p className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-800">
                {passwordError}
              </p>
            ) : null}

            <form
              onSubmit={(event) => {
                event.preventDefault();
                void handleFileSelected(passwordPromptFile, pdfPassword);
              }}
              className="mt-4 space-y-3"
            >
              <input
                type="password"
                autoFocus
                required
                value={pdfPassword}
                onChange={(e) => setPdfPassword(e.target.value)}
                placeholder="Enter PDF password (e.g. RAVI1990)"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setPasswordPromptFile(null);
                    setPdfPassword("");
                    setPasswordError(null);
                  }}
                  className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isProcessing}
                  className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-60"
                >
                  {isProcessing ? "Unlocking…" : "Unlock & Verify"}
                </button>
              </div>
            </form>
          </div>
        ) : null}

        {!selectedPdf || !pdfDocument ? (
          <div className="mt-10">
            <FileDropzone
              onFileSelected={handleFileSelected}
              isProcessing={isProcessing}
              processingLabel={processingLabel}
              errorMessage={errorMessage}
              onDismissError={() => setErrorMessage(null)}
            />
            <HowItWorksSection />
          </div>
        ) : (
          <div className="mt-10">
            {errorMessage ? (
              <div
                role="alert"
                className="mb-5 flex items-start justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
              >
                <div className="flex items-start gap-2.5">
                  <AlertCircle
                    className="mt-0.5 h-4 w-4 shrink-0 text-red-600"
                    aria-hidden="true"
                  />
                  <p>{errorMessage}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setErrorMessage(null)}
                  className="shrink-0 rounded-md px-2 py-0.5 text-xs font-medium text-red-700 hover:bg-red-100"
                >
                  Dismiss
                </button>
              </div>
            ) : null}

            <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
              <div className="lg:col-span-5 xl:col-span-4">
                <DocumentInfoPanel
                  fileName={selectedPdf.fileName}
                  fileSize={selectedPdf.fileSize}
                  inspection={selectedPdf.inspection}
                  verification={selectedPdf.verification}
                  trustedEntries={trustedCerts}
                  onOpenSignModal={() => setIsSignModalOpen(true)}
                  onValidateNow={() => void handleValidateNow()}
                  onDownloadDisplayCopy={(quality, pageSize) =>
                    void handleDownloadDisplayCopy(quality, pageSize)
                  }
                  onDownloadReport={() => void handleDownloadReport()}
                  onDownloadOriginal={handleDownloadOriginal}
                  onReplaceFile={handleFileSelected}
                  onRemoveFile={handleRemoveFile}
                  onTrustCertificate={handleTrustCertificate}
                  onRemoveTrustedCertificate={handleRemoveTrustedCertificate}
                  isProcessing={isProcessing}
                  isValidating={isValidating}
                  isGeneratingDisplayCopy={isGeneratingDisplayCopy}
                  isGeneratingReport={isGeneratingReport}
                />
              </div>

              <div className="lg:col-span-7 xl:col-span-8">
                <PdfPreview
                  key={sessionId}
                  pdfDocument={pdfDocument}
                  pageCount={selectedPdf.inspection.pageCount}
                />
              </div>
            </div>

            {isSignModalOpen ? (
              <SignPdfModal
                key={`sign-${sessionId}`}
                isOpen={isSignModalOpen}
                onClose={() => setIsSignModalOpen(false)}
                originalFile={selectedPdf.file}
                pdfDocument={pdfDocument}
                pageCount={selectedPdf.inspection.pageCount}
                onLoadSignedPdf={handleLoadSignedPdf}
              />
            ) : null}
          </div>
        )}

        <PrivacySection />
      </main>

      <TrustStoreModal
        isOpen={isTrustStoreOpen}
        onClose={() => setIsTrustStoreOpen(false)}
        entries={trustedCerts}
        onImportCertificates={handleImportCertificates}
        onRemoveCertificate={handleRemoveTrustedCertificate}
        onClearAll={handleClearTrustStore}
      />

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-2 px-4 py-5 text-xs text-slate-500 sm:flex-row sm:px-6 lg:px-8">
          <p>
            <strong className="font-semibold text-slate-700">PDFVerify</strong>{" "}
            — Verify your PDF signatures. Privately.
          </p>
          <p>
            v0.3 • Local ByteRange, CMS/PKCS#7 &amp; Trust Store verification,
            signing, and permanent green-tick display copies. OCSP/CRL
            revocation is not checked offline.
          </p>
        </div>
      </footer>
    </div>
  );
}

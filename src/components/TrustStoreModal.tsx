"use client";

import { useRef, useState } from "react";
import {
  AlertCircle,
  KeyRound,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import {
  parseCertificateBytesList,
  type TrustedCertificateEntry,
} from "@/lib/crypto/trust-store";

interface TrustStoreModalProps {
  isOpen: boolean;
  onClose: () => void;
  entries: TrustedCertificateEntry[];
  onImportCertificates: (incoming: TrustedCertificateEntry[]) => void;
  onRemoveCertificate: (sha256Fingerprint: string) => void;
  onClearAll: () => void;
}

export function TrustStoreModal({
  isOpen,
  onClose,
  entries,
  onImportCertificates,
  onRemoveCertificate,
  onClearAll,
}: TrustStoreModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  if (!isOpen) {
    return null;
  }

  const handleFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) {
      return;
    }

    setErrorMessage(null);
    setSuccessMessage(null);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const parsed = await parseCertificateBytesList(bytes);
      if (parsed.length === 0) {
        setErrorMessage("No valid X.509 certificates were found in that file.");
        return;
      }
      onImportCertificates(parsed);
      setSuccessMessage(
        `Imported ${parsed.length} certificate${parsed.length === 1 ? "" : "s"} into your browser-local Trust Store.`,
      );
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setErrorMessage(
        `Could not parse certificate file (.pem, .crt, .cer, or .der): ${msg}`,
      );
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="trust-store-modal-title"
    >
      <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-600 text-white">
              <KeyRound className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="trust-store-modal-title"
                className="text-base font-semibold text-slate-900"
              >
                Local Trust Store
              </h2>
              <p className="text-xs text-slate-500">
                Saved only in this browser&apos;s localStorage — never uploaded
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close trust store modal"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-4 p-6">
          <div className="rounded-xl border border-blue-100 bg-blue-50/70 p-3.5 text-xs leading-5 text-slate-700">
            Import a Root CA or verified signer certificate (<code>.pem</code>,{" "}
            <code>.crt</code>, <code>.cer</code>, or <code>.der</code>) to turn
            valid-but-untrusted signatures into{" "}
            <strong className="text-emerald-700">Trusted (Local)</strong> inside
            PDFVerify. Tampered or invalid PDFs are always rejected.
          </div>

          {errorMessage ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800"
            >
              <AlertCircle
                className="mt-0.5 h-4 w-4 shrink-0 text-red-600"
                aria-hidden="true"
              />
              <p>{errorMessage}</p>
            </div>
          ) : null}

          {successMessage ? (
            <div className="flex items-start gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-800">
              <ShieldCheck
                className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600"
                aria-hidden="true"
              />
              <p>{successMessage}</p>
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <input
              ref={fileInputRef}
              type="file"
              accept=".pem,.crt,.cer,.der,application/x-x509-ca-cert,application/pkix-cert"
              className="sr-only"
              onChange={handleFileChange}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-blue-700"
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              Import Certificate (.pem / .crt / .cer / .der)
            </button>

            {entries.length > 0 ? (
              <button
                type="button"
                onClick={() => {
                  setErrorMessage(null);
                  setSuccessMessage(null);
                  onClearAll();
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-red-200 bg-white px-3 py-2 text-xs font-semibold text-red-700 hover:bg-red-50"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Clear all
              </button>
            ) : null}
          </div>

          {entries.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-xs text-slate-500">
              No trusted certificates added yet. You can import a CA certificate
              above or click <strong>Trust locally</strong> on any valid
              signature card.
            </div>
          ) : (
            <ul className="space-y-2.5">
              {entries.map((entry) => (
                <li
                  key={entry.sha256Fingerprint}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="truncate font-semibold text-slate-900">
                        {entry.commonName}
                      </p>
                      <p className="mt-0.5 break-words text-[11px] text-slate-600">
                        {entry.subjectFormatted}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => onRemoveCertificate(entry.sha256Fingerprint)}
                      aria-label={`Remove ${entry.commonName} from Trust Store`}
                      className="shrink-0 rounded-md p-1 text-slate-400 hover:bg-red-50 hover:text-red-600"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  </div>
                  <p className="mt-2 break-all rounded bg-white p-1.5 font-mono text-[9.5px] text-slate-600 ring-1 ring-inset ring-slate-200">
                    SHA-256: {entry.sha256Fingerprint}
                  </p>
                </li>
              ))}
            </ul>
          )}

          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

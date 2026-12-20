"use client";

import { useId, useRef, useState } from "react";
import { AlertCircle, FileUp, Loader2, Shield } from "lucide-react";
import { MAX_FILE_SIZE_MB } from "@/lib/constants";

interface FileDropzoneProps {
  onFileSelected: (file: File) => void;
  isProcessing: boolean;
  processingLabel: string;
  errorMessage: string | null;
  onDismissError: () => void;
}

export function FileDropzone({
  onFileSelected,
  isProcessing,
  processingLabel,
  errorMessage,
  onDismissError,
}: FileDropzoneProps) {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [isDragActive, setIsDragActive] = useState(false);

  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    // Reset input value so re-selecting the exact same file still triggers onChange.
    event.target.value = "";
    if (file) {
      onFileSelected(file);
    }
  };

  const handleDragOver = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    if (!isProcessing && !isDragActive) {
      setIsDragActive(true);
    }
  };

  const handleDragLeave = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    if (event.currentTarget.contains(event.relatedTarget as Node | null)) {
      return;
    }
    setIsDragActive(false);
  };

  const handleDrop = (event: React.DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    setIsDragActive(false);

    if (isProcessing) {
      return;
    }

    const file = event.dataTransfer.files?.[0];
    if (file) {
      onFileSelected(file);
    }
  };

  return (
    <div className="mx-auto w-full max-w-3xl">
      <div
        role="region"
        aria-label="PDF file upload"
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={[
          "relative rounded-2xl border-2 border-dashed bg-white p-8 text-center shadow-sm transition-colors sm:p-12",
          isDragActive
            ? "border-blue-500 bg-blue-50/70"
            : "border-slate-300 hover:border-blue-400 hover:bg-blue-50/20",
          isProcessing ? "cursor-wait opacity-95" : "cursor-pointer",
        ].join(" ")}
      >
        <input
          id={inputId}
          ref={inputRef}
          type="file"
          accept=".pdf,application/pdf"
          className="sr-only"
          aria-label="Choose a PDF file to inspect"
          onChange={handleFileChange}
          disabled={isProcessing}
        />

        {isProcessing ? (
          <div className="flex flex-col items-center gap-3 py-4">
            <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-50 text-blue-600">
              <Loader2 className="h-7 w-7 animate-spin" aria-hidden="true" />
            </div>
            <p className="text-base font-semibold text-slate-900">
              {processingLabel}
            </p>
            <p className="text-sm text-slate-500">
              Your document stays on this device throughout inspection.
            </p>
          </div>
        ) : (
          <div className="flex flex-col items-center">
            <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-blue-50 text-blue-600 ring-1 ring-inset ring-blue-100">
              <FileUp className="h-7 w-7" aria-hidden="true" />
            </div>

            <h2 className="text-lg font-semibold text-slate-900">
              Drop your PDF here to inspect it
            </h2>
            <p className="mt-1.5 text-sm text-slate-500">
              or select a file from your computer
            </p>

            <label
              htmlFor={inputId}
              className="mt-6 inline-flex cursor-pointer items-center justify-center rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white shadow-sm shadow-blue-600/20 transition-colors hover:bg-blue-700 focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-blue-600"
            >
              Browse PDF File
            </label>

            <div className="mt-6 flex flex-wrap items-center justify-center gap-x-4 gap-y-1.5 text-xs text-slate-500">
              <span>PDF files only (.pdf)</span>
              <span aria-hidden="true" className="text-slate-300">
                •
              </span>
              <span>Max size {MAX_FILE_SIZE_MB} MB</span>
              <span aria-hidden="true" className="text-slate-300">
                •
              </span>
              <span className="inline-flex items-center gap-1 text-blue-700">
                <Shield className="h-3.5 w-3.5" aria-hidden="true" />
                Never uploaded
              </span>
            </div>
          </div>
        )}
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="mt-4 flex items-start justify-between gap-3 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800"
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
            onClick={onDismissError}
            className="shrink-0 rounded-md px-2 py-0.5 text-xs font-medium text-red-700 hover:bg-red-100"
          >
            Dismiss
          </button>
        </div>
      ) : null}
    </div>
  );
}

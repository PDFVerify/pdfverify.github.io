"use client";

import { useRef, useState } from "react";
import type { PDFDocumentProxy } from "pdfjs-dist/types/src/display/api";
import {
  AlertCircle,
  CheckCircle2,
  Download,
  Eraser,
  KeyRound,
  Loader2,
  PenTool,
  ShieldCheck,
  Type,
  X,
} from "lucide-react";
import { trackEvent } from "@/lib/analytics";
import { signPdfBytes } from "@/lib/pdf-signer";
import type {
  SignatureAppearanceMode,
  SigningAlgorithm,
  SignPdfResult,
} from "@/types/signing";

type PositionPreset =
  | "bottom-right"
  | "bottom-left"
  | "bottom-center"
  | "top-right"
  | "center";

interface SignPdfModalProps {
  isOpen: boolean;
  onClose: () => void;
  originalFile: File;
  pdfDocument: PDFDocumentProxy;
  pageCount: number;
  onLoadSignedPdf: (signedBytes: Uint8Array, fileName: string) => void;
}

const STAMP_WIDTH_PT = 210;
const STAMP_HEIGHT_PT = 74;
const MARGIN_PT = 40;

const APPEARANCE_CANVAS_W = 630;
const APPEARANCE_CANVAS_H = 222;

function computePlacement(
  pageWidth: number,
  pageHeight: number,
  preset: PositionPreset,
): { x: number; y: number; width: number; height: number } {
  const width = Math.min(STAMP_WIDTH_PT, Math.max(120, pageWidth - MARGIN_PT * 2));
  const height = STAMP_HEIGHT_PT;

  switch (preset) {
    case "bottom-left":
      return { x: MARGIN_PT, y: MARGIN_PT, width, height };
    case "bottom-center":
      return { x: Math.max(12, (pageWidth - width) / 2), y: MARGIN_PT, width, height };
    case "top-right":
      return {
        x: Math.max(12, pageWidth - width - MARGIN_PT),
        y: Math.max(12, pageHeight - height - MARGIN_PT),
        width,
        height,
      };
    case "center":
      return {
        x: Math.max(12, (pageWidth - width) / 2),
        y: Math.max(12, (pageHeight - height) / 2),
        width,
        height,
      };
    case "bottom-right":
    default:
      return {
        x: Math.max(12, pageWidth - width - MARGIN_PT),
        y: MARGIN_PT,
        width,
        height,
      };
  }
}

async function renderSignatureStampJpeg(options: {
  mode: SignatureAppearanceMode;
  drawCanvas: HTMLCanvasElement | null;
  signerName: string;
  reason: string;
  location: string;
  signingTime: Date;
}): Promise<Uint8Array> {
  const out = document.createElement("canvas");
  out.width = APPEARANCE_CANVAS_W;
  out.height = APPEARANCE_CANVAS_H;
  const ctx = out.getContext("2d");
  if (!ctx) {
    throw new Error("Could not create canvas 2D context.");
  }

  // Crisp light background card
  ctx.fillStyle = "#f8fafc";
  ctx.fillRect(0, 0, out.width, out.height);

  // Left accent bar
  ctx.fillStyle = "#2563eb";
  ctx.fillRect(0, 0, 12, out.height);

  // Header metadata line
  ctx.fillStyle = "#475569";
  ctx.font = "600 18px system-ui, -apple-system, sans-serif";
  ctx.fillText("DIGITALLY SIGNED BY", 32, 34);

  // Draw either the freehand canvas or typed signature script
  if (options.mode === "draw" && options.drawCanvas) {
    ctx.drawImage(options.drawCanvas, 28, 44, 574, 108);
  } else {
    ctx.fillStyle = "#0f172a";
    ctx.font = 'italic 54px "Snell Roundhand", "Zapfino", "Brush Script MT", Georgia, serif';
    ctx.fillText(options.signerName.trim() || "Signer", 32, 118, 566);
  }

  // Subtle divider
  ctx.strokeStyle = "#cbd5e1";
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(32, 158);
  ctx.lineTo(598, 158);
  ctx.stroke();

  // Footer details
  ctx.fillStyle = "#1e293b";
  ctx.font = "600 19px system-ui, -apple-system, sans-serif";
  ctx.fillText(options.signerName.trim() || "Local Signer", 32, 182, 566);

  const dateText = `${options.signingTime.toISOString().slice(0, 19).replace("T", " ")} UTC`;
  const details = [
    dateText,
    options.reason.trim() ? `Reason: ${options.reason.trim()}` : "",
    options.location.trim() ? `Location: ${options.location.trim()}` : "",
  ]
    .filter(Boolean)
    .join("  •  ");

  ctx.fillStyle = "#64748b";
  ctx.font = "500 15px system-ui, -apple-system, sans-serif";
  ctx.fillText(details, 32, 206, 566);

  const blob = await new Promise<Blob | null>((resolve) =>
    out.toBlob(resolve, "image/jpeg", 0.92),
  );
  if (!blob) {
    throw new Error("Failed to encode signature appearance image.");
  }
  return new Uint8Array(await blob.arrayBuffer());
}

export function SignPdfModal({
  isOpen,
  onClose,
  originalFile,
  pdfDocument,
  pageCount,
  onLoadSignedPdf,
}: SignPdfModalProps) {
  const [mode, setMode] = useState<SignatureAppearanceMode>("type");
  const [signerName, setSignerName] = useState("");
  const [organization, setOrganization] = useState("");
  const [email, setEmail] = useState("");
  const [reason, setReason] = useState("Document Approval");
  const [location, setLocation] = useState("");
  const [algorithm, setAlgorithm] = useState<SigningAlgorithm>("ECDSA-P256");
  const [pageNumber, setPageNumber] = useState(1);
  const [positionPreset, setPositionPreset] =
    useState<PositionPreset>("bottom-right");
  const [hasDrawing, setHasDrawing] = useState(false);
  const [isSigning, setIsSigning] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [signedResult, setSignedResult] = useState<SignPdfResult | null>(null);

  const drawCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const isDrawingRef = useRef(false);
  const lastPointRef = useRef<{ x: number; y: number } | null>(null);

  if (!isOpen) {
    return null;
  }

  const getCanvasPoint = (event: React.PointerEvent<HTMLCanvasElement>) => {
    const canvas = drawCanvasRef.current;
    if (!canvas) {
      return { x: 0, y: 0 };
    }
    const rect = canvas.getBoundingClientRect();
    return {
      x: ((event.clientX - rect.left) / rect.width) * canvas.width,
      y: ((event.clientY - rect.top) / rect.height) * canvas.height,
    };
  };

  const handlePointerDown = (event: React.PointerEvent<HTMLCanvasElement>) => {
    event.currentTarget.setPointerCapture(event.pointerId);
    isDrawingRef.current = true;
    lastPointRef.current = getCanvasPoint(event);
  };

  const handlePointerMove = (event: React.PointerEvent<HTMLCanvasElement>) => {
    if (!isDrawingRef.current || !drawCanvasRef.current || !lastPointRef.current) {
      return;
    }
    const ctx = drawCanvasRef.current.getContext("2d");
    if (!ctx) {
      return;
    }
    const next = getCanvasPoint(event);
    ctx.strokeStyle = "#0f172a";
    ctx.lineWidth = 4;
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.beginPath();
    ctx.moveTo(lastPointRef.current.x, lastPointRef.current.y);
    ctx.lineTo(next.x, next.y);
    ctx.stroke();
    lastPointRef.current = next;
    if (!hasDrawing) {
      setHasDrawing(true);
    }
  };

  const handlePointerUp = () => {
    isDrawingRef.current = false;
    lastPointRef.current = null;
  };

  const handleClearCanvas = () => {
    const canvas = drawCanvasRef.current;
    if (!canvas) {
      return;
    }
    const ctx = canvas.getContext("2d");
    ctx?.clearRect(0, 0, canvas.width, canvas.height);
    setHasDrawing(false);
  };

  const handleSignSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedName = signerName.trim();
    if (!trimmedName) {
      setErrorMessage("Please enter your signer name.");
      return;
    }
    if (mode === "draw" && !hasDrawing) {
      setErrorMessage("Please draw your signature or switch to Type mode.");
      return;
    }

    setIsSigning(true);
    try {
      const signingTime = new Date();
      const targetPage = await pdfDocument.getPage(pageNumber);
      const viewport = targetPage.getViewport({ scale: 1 });
      const pageRefNum = targetPage.ref?.num ?? null;
      const placement = {
        pageNumber,
        ...computePlacement(viewport.width, viewport.height, positionPreset),
      };

      const appearanceJpegBytes = await renderSignatureStampJpeg({
        mode,
        drawCanvas: drawCanvasRef.current,
        signerName: trimmedName,
        reason,
        location,
        signingTime,
      });

      const originalBytes = new Uint8Array(await originalFile.arrayBuffer());

      const result = await signPdfBytes(originalBytes, originalFile.name, {
        signerName: trimmedName,
        organization: organization.trim() || undefined,
        email: email.trim() || undefined,
        reason: reason.trim() || undefined,
        location: location.trim() || undefined,
        algorithm,
        placement,
        pageRefNum,
        appearanceJpegBytes,
        appearanceImageWidth: APPEARANCE_CANVAS_W,
        appearanceImageHeight: APPEARANCE_CANVAS_H,
        signingTime,
      });

      setSignedResult(result);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setErrorMessage(msg);
    } finally {
      setIsSigning(false);
    }
  };

  const handleDownloadSigned = () => {
    if (!signedResult) {
      return;
    }
    const copy = new Uint8Array(signedResult.signedBytes.byteLength);
    copy.set(signedResult.signedBytes);
    const blob = new Blob([copy.buffer], { type: "application/pdf" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = signedResult.suggestedFileName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    trackEvent({
      event: "pdf_downloaded",
      download_type: "signed_copy",
    });
  };

  const handleDownloadPem = () => {
    if (!signedResult) {
      return;
    }
    const blob = new Blob([signedResult.certificatePem], {
      type: "application/x-pem-file",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${signedResult.suggestedFileName.replace(/\.pdf$/i, "")}-cert.pem`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleVerifyNow = () => {
    if (!signedResult) {
      return;
    }
    onLoadSignedPdf(signedResult.signedBytes, signedResult.suggestedFileName);
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sign-pdf-modal-title"
    >
      <div className="max-h-[92vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-blue-600 text-white">
              <PenTool className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <h2
                id="sign-pdf-modal-title"
                className="text-base font-semibold text-slate-900"
              >
                Sign PDF Locally
              </h2>
              <p className="text-xs text-slate-500">
                Visual stamp + real CMS/PKCS#7 signature inside your browser
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sign modal"
            className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {signedResult ? (
          <div className="space-y-4 p-6">
            <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4">
              <div className="flex items-start gap-2.5">
                <CheckCircle2
                  className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600"
                  aria-hidden="true"
                />
                <div>
                  <p className="text-sm font-semibold text-emerald-900">
                    PDF signed successfully
                  </p>
                  <p className="mt-1 text-xs leading-5 text-emerald-800">
                    Applied an incremental PDF update with a visual stamp and a{" "}
                    <strong>{signedResult.algorithm}</strong>{" "}
                    <code>adbe.pkcs7.detached</code> signature. Original bytes
                    are preserved unchanged.
                  </p>
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs">
              <dl className="space-y-1.5">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Output file</dt>
                  <dd className="break-all font-medium text-slate-900">
                    {signedResult.suggestedFileName}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Field name</dt>
                  <dd className="font-mono text-[11px] text-slate-800">
                    {signedResult.fieldName}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Certificate</dt>
                  <dd className="break-words text-right text-slate-800">
                    {signedResult.certificateSubject}
                  </dd>
                </div>
              </dl>
              <div className="mt-3 border-t border-slate-200 pt-2.5">
                <p className="text-[10px] font-medium uppercase tracking-wide text-slate-500">
                  SHA-256 Certificate Fingerprint
                </p>
                <p className="mt-1 break-all rounded bg-white p-2 font-mono text-[10px] text-slate-700 ring-1 ring-inset ring-slate-200">
                  {signedResult.certificateFingerprint}
                </p>
              </div>
            </div>

            <div className="flex flex-col gap-2.5">
              <button
                type="button"
                onClick={handleDownloadSigned}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-blue-700"
              >
                <Download className="h-4 w-4" aria-hidden="true" />
                Download Signed PDF
              </button>

              <button
                type="button"
                onClick={handleVerifyNow}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm font-semibold text-emerald-800 hover:bg-emerald-100"
              >
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Open &amp; Verify Signed PDF
              </button>

              <button
                type="button"
                onClick={handleDownloadPem}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
                Download Public Certificate (.pem)
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSignSubmit} className="space-y-4 p-6">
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

            {/* Appearance mode switch */}
            <div>
              <span className="block text-xs font-semibold text-slate-800">
                Visual Signature
              </span>
              <div className="mt-1.5 grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setMode("type")}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition-colors ${
                    mode === "type"
                      ? "border-blue-600 bg-blue-50 text-blue-700"
                      : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                  }`}
                >
                  <Type className="h-3.5 w-3.5" aria-hidden="true" />
                  Type Signature
                </button>
                <button
                  type="button"
                  onClick={() => setMode("draw")}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition-colors ${
                    mode === "draw"
                      ? "border-blue-600 bg-blue-50 text-blue-700"
                      : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                  }`}
                >
                  <PenTool className="h-3.5 w-3.5" aria-hidden="true" />
                  Draw Signature
                </button>
              </div>

              {mode === "type" ? (
                <div className="mt-2.5 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-center">
                  <p
                    className="min-h-10 text-2xl italic text-slate-900"
                    style={{
                      fontFamily:
                        '"Snell Roundhand", "Zapfino", "Brush Script MT", Georgia, serif',
                    }}
                  >
                    {signerName.trim() || "Your signature preview"}
                  </p>
                </div>
              ) : (
                <div className="mt-2.5">
                  <div className="relative overflow-hidden rounded-xl border border-slate-300 bg-white">
                    <canvas
                      ref={drawCanvasRef}
                      width={574}
                      height={108}
                      onPointerDown={handlePointerDown}
                      onPointerMove={handlePointerMove}
                      onPointerUp={handlePointerUp}
                      onPointerCancel={handlePointerUp}
                      className="h-28 w-full touch-none cursor-crosshair"
                      aria-label="Draw your signature"
                    />
                    {!hasDrawing ? (
                      <span className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-slate-400">
                        Draw your signature here
                      </span>
                    ) : null}
                  </div>
                  <div className="mt-1 flex justify-end">
                    <button
                      type="button"
                      onClick={handleClearCanvas}
                      className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
                    >
                      <Eraser className="h-3 w-3" aria-hidden="true" />
                      Clear
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Signer details */}
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block sm:col-span-2">
                <span className="text-xs font-medium text-slate-700">
                  Signer Name <span className="text-red-500">*</span>
                </span>
                <input
                  type="text"
                  required
                  value={signerName}
                  onChange={(e) => setSignerName(e.target.value)}
                  placeholder="e.g. Jane Doe"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">
                  Organization
                </span>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  placeholder="Optional"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">Email</span>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="Optional"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">Reason</span>
                <input
                  type="text"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  placeholder="Document Approval"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">
                  Location
                </span>
                <input
                  type="text"
                  value={location}
                  onChange={(e) => setLocation(e.target.value)}
                  placeholder="Optional"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none focus:ring-2 focus:ring-blue-500/20"
                />
              </label>
            </div>

            {/* Placement & Algorithm */}
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="block">
                <span className="text-xs font-medium text-slate-700">Page</span>
                <select
                  value={pageNumber}
                  onChange={(e) => setPageNumber(Number(e.target.value))}
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  {Array.from({ length: pageCount }, (_, i) => i + 1).map((p) => (
                    <option key={p} value={p}>
                      Page {p}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">
                  Position
                </span>
                <select
                  value={positionPreset}
                  onChange={(e) =>
                    setPositionPreset(e.target.value as PositionPreset)
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="bottom-right">Bottom right</option>
                  <option value="bottom-left">Bottom left</option>
                  <option value="bottom-center">Bottom center</option>
                  <option value="top-right">Top right</option>
                  <option value="center">Center</option>
                </select>
              </label>

              <label className="block">
                <span className="text-xs font-medium text-slate-700">
                  Key Type
                </span>
                <select
                  value={algorithm}
                  onChange={(e) =>
                    setAlgorithm(e.target.value as SigningAlgorithm)
                  }
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 focus:border-blue-500 focus:outline-none"
                >
                  <option value="ECDSA-P256">ECDSA P-256</option>
                  <option value="RSA-2048">RSA-2048</option>
                </select>
              </label>
            </div>

            {/* Honest self-signed cert disclaimer */}
            <div className="rounded-xl border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 text-[11px] leading-4 text-amber-900">
              <strong>Local self-signed certificate:</strong> Generates an
              ephemeral, non-extractable keypair in your browser. It provides
              verifiable cryptographic integrity, not external CA/AATL identity
              trust.
            </div>

            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={onClose}
                disabled={isSigning}
                className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSigning}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isSigning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    Signing locally…
                  </>
                ) : (
                  <>
                    <PenTool className="h-4 w-4" aria-hidden="true" />
                    Sign &amp; Prepare Download
                  </>
                )}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}

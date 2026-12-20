"use client";

import { useEffect, useRef, useState } from "react";
import type {
  PDFDocumentProxy,
  RenderTask,
} from "pdfjs-dist/types/src/display/api";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  Loader2,
  RotateCcw,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  DEFAULT_ZOOM,
  MAX_ZOOM,
  MIN_ZOOM,
  ZOOM_STEP,
} from "@/lib/constants";

interface PdfPreviewProps {
  pdfDocument: PDFDocumentProxy;
  pageCount: number;
}

export function PdfPreview({ pdfDocument, pageCount }: PdfPreviewProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [currentPage, setCurrentPage] = useState(1);
  const [zoom, setZoom] = useState(DEFAULT_ZOOM);
  const [renderKey, setRenderKey] = useState<string>("");
  const [renderError, setRenderError] = useState<string | null>(null);

  const activeKey = `${currentPage}:${zoom}`;
  const isRendering = renderKey !== activeKey && renderError === null;

  useEffect(() => {
    let isCancelled = false;
    let renderTask: RenderTask | null = null;
    let loadedPage: Awaited<ReturnType<PDFDocumentProxy["getPage"]>> | null =
      null;

    const renderPage = async () => {
      const canvas = canvasRef.current;
      if (!canvas) {
        return;
      }

      try {
        loadedPage = await pdfDocument.getPage(currentPage);
        if (isCancelled) {
          return;
        }

        const viewport = loadedPage.getViewport({ scale: zoom });
        const pixelRatio = Math.min(window.devicePixelRatio || 1, 2);

        canvas.width = Math.max(1, Math.floor(viewport.width * pixelRatio));
        canvas.height = Math.max(1, Math.floor(viewport.height * pixelRatio));
        canvas.style.width = `${Math.floor(viewport.width)}px`;
        canvas.style.height = `${Math.floor(viewport.height)}px`;

        const transform =
          pixelRatio !== 1 ? [pixelRatio, 0, 0, pixelRatio, 0, 0] : undefined;

        renderTask = loadedPage.render({
          canvas,
          viewport,
          transform,
        });

        await renderTask.promise;
        if (!isCancelled) {
          setRenderError(null);
          setRenderKey(`${currentPage}:${zoom}`);
        }
      } catch (error) {
        const errorName =
          typeof error === "object" &&
          error !== null &&
          "name" in error &&
          typeof error.name === "string"
            ? error.name
            : "";
        if (errorName === "RenderingCancelledException" || isCancelled) {
          return;
        }
        setRenderError(`Could not render page ${currentPage} of this PDF.`);
      } finally {
        if (loadedPage) {
          loadedPage.cleanup();
        }
      }
    };

    void renderPage();

    return () => {
      isCancelled = true;
      if (renderTask) {
        renderTask.cancel();
      }
    };
  }, [pdfDocument, currentPage, zoom]);

  const handlePreviousPage = () => {
    setRenderError(null);
    setCurrentPage((prev) => Math.max(1, prev - 1));
  };

  const handleNextPage = () => {
    setRenderError(null);
    setCurrentPage((prev) => Math.min(pageCount, prev + 1));
  };

  const handleZoomOut = () => {
    setRenderError(null);
    setZoom((prev) => Math.max(MIN_ZOOM, Number((prev - ZOOM_STEP).toFixed(2))));
  };

  const handleZoomIn = () => {
    setRenderError(null);
    setZoom((prev) => Math.min(MAX_ZOOM, Number((prev + ZOOM_STEP).toFixed(2))));
  };

  const handleResetZoom = () => {
    setRenderError(null);
    setZoom(DEFAULT_ZOOM);
  };

  const zoomPercent = Math.round(zoom * 100);

  return (
    <section
      aria-label="PDF preview"
      className="flex h-full min-h-[540px] flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-sm"
    >
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-slate-50/80 px-4 py-2.5">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={handlePreviousPage}
            disabled={currentPage <= 1}
            aria-label="Previous page"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronLeft className="h-4 w-4" aria-hidden="true" />
          </button>

          <span
            aria-live="polite"
            className="min-w-[96px] px-2 text-center text-xs font-medium text-slate-700"
          >
            Page <strong className="text-slate-900">{currentPage}</strong> of{" "}
            <strong className="text-slate-900">{pageCount}</strong>
          </span>

          <button
            type="button"
            onClick={handleNextPage}
            disabled={currentPage >= pageCount}
            aria-label="Next page"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ChevronRight className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={handleZoomOut}
            disabled={zoom <= MIN_ZOOM}
            aria-label="Zoom out"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ZoomOut className="h-4 w-4" aria-hidden="true" />
          </button>

          <span className="min-w-[48px] text-center text-xs font-semibold tabular-nums text-slate-700">
            {zoomPercent}%
          </span>

          <button
            type="button"
            onClick={handleZoomIn}
            disabled={zoom >= MAX_ZOOM}
            aria-label="Zoom in"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <ZoomIn className="h-4 w-4" aria-hidden="true" />
          </button>

          <button
            type="button"
            onClick={handleResetZoom}
            disabled={zoom === DEFAULT_ZOOM}
            aria-label="Reset zoom to 100%"
            title="Reset zoom"
            className="ml-1 inline-flex h-8 items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span className="hidden sm:inline">Reset</span>
          </button>
        </div>
      </div>

      {/* Canvas Stage */}
      <div className="relative flex flex-1 items-start justify-center overflow-auto bg-slate-100 p-4 sm:p-6">
        {renderError ? (
          <div
            role="alert"
            className="my-auto flex max-w-sm flex-col items-center gap-2 rounded-xl border border-red-200 bg-white p-6 text-center shadow-sm"
          >
            <AlertCircle className="h-6 w-6 text-red-600" aria-hidden="true" />
            <p className="text-sm font-medium text-slate-900">
              Preview unavailable
            </p>
            <p className="text-xs text-slate-600">{renderError}</p>
          </div>
        ) : (
          <div className="relative inline-block rounded-md bg-white shadow-md ring-1 ring-slate-200/80">
            <canvas
              ref={canvasRef}
              aria-label={`PDF page ${currentPage} preview`}
              className="block rounded-md"
            />
            {isRendering ? (
              <div className="absolute inset-0 flex items-center justify-center rounded-md bg-white/70 backdrop-blur-[1px]">
                <div className="flex items-center gap-2 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 shadow-sm">
                  <Loader2
                    className="h-3.5 w-3.5 animate-spin text-blue-600"
                    aria-hidden="true"
                  />
                  Rendering page {currentPage}…
                </div>
              </div>
            ) : null}
          </div>
        )}
      </div>
    </section>
  );
}

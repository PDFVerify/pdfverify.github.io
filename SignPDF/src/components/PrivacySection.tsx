import { Lock, MonitorCheck, FileCheck2 } from "lucide-react";

const PILLARS = [
  {
    icon: Lock,
    title: "No uploads, ever",
    description:
      "PDFVerify has no PDF upload API. Your document bytes stay inside your browser tab and are never sent to external servers.",
  },
  {
    icon: MonitorCheck,
    title: "Local crypto verification",
    description:
      "PDF.js inspection, ByteRange checks, CMS/PKCS#7 signature verification, and certificate parsing run locally via Web Crypto API.",
  },
  {
    icon: FileCheck2,
    title: "Original file preserved",
    description:
      "Downloading the original PDF returns your exact unmodified file bytes. Object URLs and PDF resources are released on removal.",
  },
] as const;

export function PrivacySection() {
  return (
    <section
      aria-labelledby="privacy-heading"
      className="mt-12 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm sm:p-8"
    >
      <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2
            id="privacy-heading"
            className="text-base font-semibold text-slate-900"
          >
            Privacy by architecture
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            Designed so sensitive documents never leave your device.
          </p>
        </div>
        <span className="mt-2 inline-flex w-fit items-center gap-1.5 rounded-full bg-blue-50 px-3 py-1 text-xs font-medium text-blue-700 ring-1 ring-inset ring-blue-100 sm:mt-0">
          <Lock className="h-3.5 w-3.5" aria-hidden="true" />
          Zero server processing
        </span>
      </div>

      <div className="mt-6 grid gap-5 md:grid-cols-3">
        {PILLARS.map(({ icon: Icon, title, description }) => (
          <div
            key={title}
            className="rounded-xl border border-slate-100 bg-slate-50/80 p-4"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-white text-blue-600 shadow-xs ring-1 ring-slate-200">
              <Icon className="h-4 w-4" aria-hidden="true" />
            </div>
            <h3 className="mt-3 text-sm font-semibold text-slate-900">
              {title}
            </h3>
            <p className="mt-1 text-xs leading-5 text-slate-600">
              {description}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}

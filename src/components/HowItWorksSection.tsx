import { CheckCircle2, FileUp, ShieldCheck } from "lucide-react";

const STEPS = [
  {
    number: "1",
    label: "Upload",
    icon: FileUp,
    description:
      "Drop your PDF (enter the password if it has one — it stays in memory and is never logged).",
  },
  {
    number: "2",
    label: "Real validation",
    icon: ShieldCheck,
    description:
      "We verify the signature cryptographically: integrity, the CCA India issuer chain, and post-signing modifications. Revocation (OCSP/CRL) is not checked offline so zero data leaves your device.",
  },
  {
    number: "3",
    label: "Verified display copy",
    icon: CheckCircle2,
    description:
      "Only if every check passes, you get a flattened copy showing a permanent green tick, signer, and date. If anything fails, you get a clear report and no tick, ever.",
  },
] as const;

export function HowItWorksSection() {
  return (
    <section
      aria-labelledby="how-it-works-heading"
      className="mx-auto mt-10 max-w-5xl"
    >
      <h2 id="how-it-works-heading" className="sr-only">
        How PDFVerify works
      </h2>
      <div className="grid gap-4 md:grid-cols-3">
        {STEPS.map(({ number, label, icon: Icon, description }) => (
          <div
            key={number}
            className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
          >
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700 ring-1 ring-inset ring-emerald-200">
                <Icon className="h-4 w-4" aria-hidden="true" />
              </div>
              <p className="text-sm font-semibold text-slate-900">
                <span className="text-emerald-700">{number}</span> · {label}
              </p>
            </div>
            <p className="mt-2.5 text-xs leading-5 text-slate-600">
              {description}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
}

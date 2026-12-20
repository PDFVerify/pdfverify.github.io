import { KeyRound, Lock, ShieldCheck } from "lucide-react";

interface HeaderProps {
  trustedCertCount?: number;
  onOpenTrustStore?: () => void;
}

export function Header({ trustedCertCount = 0, onOpenTrustStore }: HeaderProps) {
  return (
    <header className="sticky top-0 z-20 border-b border-slate-200/80 bg-white/95 backdrop-blur">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-blue-600 text-white shadow-sm shadow-blue-600/20">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-lg font-semibold tracking-tight text-slate-900">
                PDFVerify
              </span>
              <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 ring-1 ring-inset ring-slate-200">
                v0.3
              </span>
            </div>
            <p className="truncate text-xs text-slate-500">
              Verify your PDF signatures. Privately.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {onOpenTrustStore ? (
            <button
              type="button"
              onClick={onOpenTrustStore}
              className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:border-emerald-200 hover:bg-emerald-50 hover:text-emerald-800"
            >
              <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Trust Store
                {trustedCertCount > 0 ? ` (${trustedCertCount})` : ""}
              </span>
            </button>
          ) : null}

          <div className="hidden items-center gap-1.5 rounded-full border border-blue-100 bg-blue-50 px-3 py-1.5 text-xs font-medium text-blue-700 sm:flex">
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            <span>100% Browser-Local</span>
          </div>
        </div>
      </div>
    </header>
  );
}

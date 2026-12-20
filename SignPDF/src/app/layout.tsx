import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PDFVerify — Validate Indian government PDF signatures",
  description:
    "Verify e-Aadhaar, Tamil Nadu & all-state e-District certificates, DigiLocker documents and PAN e-cards against India's CCA trust hierarchy locally in your browser — and download a display copy with a permanent green tick.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">
        {children}
      </body>
    </html>
  );
}

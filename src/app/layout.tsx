import type { Metadata } from "next";
import Script from "next/script";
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
        <Script id="gtm-init" strategy="afterInteractive">
          {`window.dataLayer = window.dataLayer || [];
window.dataLayer.push({'gtm.start': new Date().getTime(), event: 'gtm.js'});
function gtag(){dataLayer.push(arguments);}
gtag('js', new Date());`}
        </Script>
        <Script
          async
          src="https://www.googletagmanager.com/gtm.js?id=GTM-T3XCTZL9"
          strategy="afterInteractive"
        />
        {children}
      </body>
    </html>
  );
}

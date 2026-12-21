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
      <head>
        <script
          async
          src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-4162567552398790"
          crossOrigin="anonymous"
        />
      </head>
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">
        <Script id="ga4-init" strategy="afterInteractive">
          {`window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
window.gtag = gtag;
gtag('js', new Date());
gtag('config', 'G-XVH072K6FE');`}
        </Script>
        <Script
          async
          src="https://www.googletagmanager.com/gtag/js?id=G-XVH072K6FE"
          strategy="afterInteractive"
        />
        {children}
      </body>
    </html>
  );
}

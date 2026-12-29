import type { Metadata } from "next";
import type { ReactNode } from "react";

import { LanguageProvider } from "@/components/LanguageProvider";
import { Navbar } from "@/components/Navbar";

import "./globals.css";

export const metadata: Metadata = {
  title: "SecScan AI — Continuous External Security Scanning",
  description:
    "Non-destructive external attack surface scanning, evidence-anchored AI remediation guidance, and executive PDF reporting.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" dir="ltr" className="dark">
      <body className="min-h-screen bg-[#070B14] font-sans text-slate-100 antialiased selection:bg-emerald-500/30 selection:text-emerald-200">
        <LanguageProvider>
          <div className="flex min-h-screen flex-col bg-cyber-grid">
            <Navbar />
            <main className="flex-1">{children}</main>
            <footer className="border-t border-slate-800/80 bg-[#0B1120]/70 py-6 text-center text-xs text-slate-500">
              <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-2 px-4 sm:flex-row sm:px-6 lg:px-8">
                <span>
                  SecScan AI — Authorized, Non-Destructive External Security Hygiene
                </span>
                <span className="font-mono text-[11px] text-slate-500">
                  INV-01 Verified Ownership · INV-05 Grounded AI · INV-09 Contained PDF
                </span>
              </div>
            </footer>
          </div>
        </LanguageProvider>
      </body>
    </html>
  );
}

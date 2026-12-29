"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Globe, LayoutDashboard, ShieldCheck, Radar } from "lucide-react";

import { useLanguage } from "./LanguageProvider";

export function Navbar() {
  const pathname = usePathname();
  const { locale, dict, toggleLocale } = useLanguage();

  const isLanding = pathname === "/";
  const isDashboard = pathname.startsWith("/dashboard");

  return (
    <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#0B1120]/85 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-7xl items-center justify-between px-4 sm:px-6 lg:px-8">
        <Link
          href="/"
          className="group flex items-center gap-2.5 text-slate-100 transition-colors hover:text-emerald-300"
        >
          <span className="flex h-9 w-9 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 shadow-sm shadow-emerald-500/10 transition-transform group-hover:scale-105">
            <ShieldCheck className="h-5 w-5" />
          </span>
          <div className="flex flex-col leading-none">
            <span className="text-base font-semibold tracking-tight">
              SecScan <span className="text-emerald-400">AI</span>
            </span>
            <span className="mt-0.5 text-[10px] font-medium uppercase tracking-widest text-slate-400">
              Attack Surface Hygiene
            </span>
          </div>
        </Link>

        <nav className="flex items-center gap-1.5 sm:gap-2">
          <Link
            href="/"
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
              isLanding
                ? "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30"
                : "text-slate-300 hover:bg-slate-800/70 hover:text-slate-100"
            }`}
          >
            <Radar className="h-4 w-4" />
            <span>{dict.nav.freeChecker}</span>
          </Link>

          <Link
            href="/dashboard"
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
              isDashboard
                ? "bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-500/30"
                : "text-slate-300 hover:bg-slate-800/70 hover:text-slate-100"
            }`}
          >
            <LayoutDashboard className="h-4 w-4" />
            <span>{dict.nav.dashboard}</span>
          </Link>

          <button
            type="button"
            onClick={toggleLocale}
            aria-label="Toggle language and text direction"
            className="ms-1 inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/80 px-2.5 py-2 text-xs font-semibold text-slate-200 transition-colors hover:border-emerald-500/50 hover:text-emerald-300"
          >
            <Globe className="h-3.5 w-3.5 text-cyan-400" />
            <span>{locale === "en" ? "EN / کوردی" : "کوردی / EN"}</span>
          </button>
        </nav>
      </div>
    </header>
  );
}

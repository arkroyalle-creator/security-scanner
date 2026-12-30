"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Check,
  ChevronDown,
  Globe,
  LayoutDashboard,
  Radar,
  ShieldCheck,
} from "lucide-react";

import type { Locale } from "@/lib/i18n";
import { useLanguage } from "./LanguageProvider";

const UI_LOCALE_OPTIONS: ReadonlyArray<{
  code: Locale;
  shortCode: string;
  label: string;
}> = [
  { code: "en", shortCode: "EN", label: "English (Default)" },
  { code: "ckb", shortCode: "CKB", label: "کوردی (Sorani)" },
];

export function Navbar() {
  const pathname = usePathname();
  const { locale, dict, setLocale } = useLanguage();
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const isLanding = pathname === "/";
  const isDashboard = pathname.startsWith("/dashboard");

  useEffect(() => {
    if (!menuOpen) return;

    function handleMouseDown(event: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setMenuOpen(false);
      }
    }

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [menuOpen]);

  const currentShortCode = locale === "ckb" ? "CKB" : "EN";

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

          <div ref={menuRef} className="relative ms-1">
            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-label="Interface language"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              className="inline-flex items-center gap-1 rounded-md border border-slate-800 bg-slate-900/50 px-2 py-1.5 text-[11px] font-medium text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-200"
            >
              <Globe className="h-3.5 w-3.5 text-slate-500" />
              <span dir="ltr" className="font-mono tracking-wide">
                {currentShortCode}
              </span>
              <ChevronDown className="h-3 w-3 text-slate-500" />
            </button>

            {menuOpen && (
              <div
                role="menu"
                aria-label="Select interface language"
                className="absolute end-0 mt-1.5 w-44 rounded-xl border border-slate-800 bg-[#0B1120] p-1 shadow-xl"
              >
                {UI_LOCALE_OPTIONS.map((opt) => {
                  const selected = locale === opt.code;
                  return (
                    <button
                      key={opt.code}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      onClick={() => {
                        setLocale(opt.code);
                        setMenuOpen(false);
                      }}
                      className={`flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-xs transition-colors ${
                        selected
                          ? "bg-slate-800/90 font-semibold text-slate-100"
                          : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                      }`}
                    >
                      <span>{opt.label}</span>
                      {selected && (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      )}
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </nav>
      </div>
    </header>
  );
}

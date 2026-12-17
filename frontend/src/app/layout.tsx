import type { Metadata } from "next";
import { Geist, Geist_Mono, Instrument_Serif } from "next/font/google";
import Link from "next/link";
import { headers } from "next/headers";
import { ShieldCheck } from "lucide-react";
import ThemeToggle, { THEME_SCRIPT } from "@/components/ThemeToggle";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });
const serif = Instrument_Serif({ variable: "--font-serif-italic", subsets: ["latin"], weight: "400", style: "italic" });

export const metadata: Metadata = {
  title: "ShipSafe — Don't just ship fast. Ship securely.",
  description:
    "Scan your website for security configuration weaknesses and get practical fixes from ShipSafe's security agent.",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Per-request nonce from src/proxy.ts; the CSP allows only scripts that carry it.
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning className={`${geistSans.variable} ${geistMono.variable} ${serif.variable} h-full antialiased`}>
      <head>
        <script nonce={nonce} dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      </head>
      <body className="min-h-full flex flex-col font-sans">
        <header className="sticky top-0 z-30 border-b border-line/80 bg-paper/85 backdrop-blur">
          <nav className="mx-auto flex h-14 max-w-6xl items-center justify-between px-4 sm:px-6">
            <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
              <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-ink text-paper">
                <ShieldCheck className="h-4 w-4" aria-hidden />
              </span>
              ShipSafe
            </Link>
            <div className="flex items-center gap-1 text-sm text-muted">
              <Link href="/#checks" className="hidden rounded-md px-3 py-1.5 hover:text-ink sm:block">Checks</Link>
              <Link href="/#agent" className="hidden rounded-md px-3 py-1.5 hover:text-ink sm:block">For agents</Link>
              <Link href="/#faq" className="hidden rounded-md px-3 py-1.5 hover:text-ink sm:block">FAQ</Link>
              <ThemeToggle />
              <Link href="/#scan" className="ml-1 rounded-full bg-ink px-4 py-1.5 font-medium text-paper transition hover:bg-ink-2">Scan a site</Link>
            </div>
          </nav>
        </header>
        <main className="flex-1">{children}</main>
        <footer className="border-t border-line/80">
          <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 py-8 text-sm text-dim sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <p>ShipSafe — passive, preliminary security configuration assessment. Not a penetration test.</p>
            <p>Built for Merry Shipmas 2026 · Fetch.ai Agentverse · ASI:One</p>
          </div>
        </footer>
      </body>
    </html>
  );
}

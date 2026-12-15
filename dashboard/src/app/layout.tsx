import type { Metadata, Viewport } from "next";
import Script from "next/script";
import { headers } from "next/headers";
import type { ReactNode } from "react";
import { TexturePatterns } from "@/components/charts/patterns";
import "./globals.css";

export const metadata: Metadata = {
  title: "Honeybee Security",
  description: "Operator console for the Honeybee AI agent security gateway.",
  robots: { index: false, follow: false },
  icons: { icon: "/icon.svg" },
};

export const viewport: Viewport = {
  colorScheme: "light dark",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Reading the request headers makes every page dynamic, which the per-request CSP nonce needs.
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="bg-page text-ink antialiased">
        <Script src="/theme-init.js" strategy="beforeInteractive" nonce={nonce} />
        <TexturePatterns />
        {children}
      </body>
    </html>
  );
}

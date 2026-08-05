import type { Metadata } from "next";
import "./globals.css";
import { Providers } from "./providers";

export const metadata: Metadata = {
  title: "ACME Support · AI LLM Security Gateway",
  description:
    "Customer support assistant protected by the AI LLM Security Gateway — conversation-level attack detection for OpenAI-compatible applications.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        {/*
          Theme is applied before paint so a returning user never sees a flash of
          the wrong theme. The string is a static literal with no interpolation and
          no user input — the standard Next.js pattern for this, and the reason
          noDangerouslySetInnerHtml is disabled in biome.json.
        */}
        <script
          dangerouslySetInnerHTML={{
            __html: `try{var t=localStorage.getItem('aisec-theme')||'dark';document.documentElement.classList.toggle('dark',t==='dark');}catch(e){}`,
          }}
        />
      </head>
      <body className="min-h-screen bg-background">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}

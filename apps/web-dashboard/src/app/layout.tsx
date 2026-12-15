import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "GuardURL Enterprise · Real-Time Phishing & Web Threat Protection",
  description:
    "Enterprise web threat protection that inspects suspicious links in milliseconds before your team clicks, backed by live security monitoring and plain-English AI guidance.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-[#f3f7f4] font-sans text-slate-900 antialiased selection:bg-emerald-500/25 selection:text-emerald-950">
        {children}
      </body>
    </html>
  );
}

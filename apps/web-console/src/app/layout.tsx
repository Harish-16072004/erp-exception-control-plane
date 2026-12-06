import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ERP Exception Intelligence & Autonomous Modernization Control Plane",
  description:
    "Zero-Trust MCP Control Plane for O2C Diagnostics, AST Refactoring, and Neon Equivalence Verification",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090d16] text-slate-100 antialiased">{children}</body>
    </html>
  );
}

import type { ReactNode } from "react";
import { AuthProvider } from "@/components/auth";
import { Shell } from "@/components/shell";

export default function ConsoleLayout({ children }: { children: ReactNode }) {
  return (
    <AuthProvider>
      <Shell>{children}</Shell>
    </AuthProvider>
  );
}

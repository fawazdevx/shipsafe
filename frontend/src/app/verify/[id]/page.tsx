import { Suspense } from "react";
import type { Metadata } from "next";
import VerifyView from "@/components/VerifyView";

export const metadata: Metadata = {
  title: "Verify a ShipSafe verdict",
  description: "Check that a ShipSafe security verdict was signed by the ShipSafe Fetch.ai agent and has not been changed.",
};

export default function VerifyPage() {
  return (
    <Suspense fallback={<div className="mx-auto max-w-3xl px-4 py-16 text-muted sm:px-6">Checking the signature…</div>}>
      <VerifyView />
    </Suspense>
  );
}

import { Suspense } from "react";
import ReportView from "@/components/ReportView";

export default function ReportPage() {
  return (
    <Suspense fallback={<div className="mx-auto max-w-6xl px-4 py-16 text-muted sm:px-6">Loading report…</div>}>
      <ReportView />
    </Suspense>
  );
}

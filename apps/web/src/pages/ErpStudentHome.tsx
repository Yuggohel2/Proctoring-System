import { ShieldCheck } from 'lucide-react';

/** Owned by Karan — M1: Mock University ERP Student Home */
export function ErpStudentHome() {
  return (
    <main className="min-h-dvh p-8">
      <div className="nb-card mx-auto max-w-2xl p-6">
        <div className="flex items-center gap-3">
          <ShieldCheck className="h-6 w-6 text-[#2563EB]" />
          <h1 className="text-2xl font-bold">Proctoring System — Student Portal</h1>
        </div>
        <p className="mt-2 text-sm text-gray-700">M0 shell ready. Assigned to Karan (M1).</p>
      </div>
    </main>
  );
}

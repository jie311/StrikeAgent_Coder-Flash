'use client';

import { Suspense } from 'react';
import AppShell from '../../components/AppShell';
import Projects from '../../views/Projects';

export default function Page() {
  return (
    <AppShell>
      <Suspense fallback={<div className="card">页面加载中…</div>}>
        <Projects />
      </Suspense>
    </AppShell>
  );
}

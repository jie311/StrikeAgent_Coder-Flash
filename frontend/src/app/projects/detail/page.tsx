'use client';

import { Suspense } from 'react';
import AppShell from '../../../components/AppShell';
import ProjectDetail from '../../../views/ProjectDetail';

export default function Page() {
  return (
    <AppShell>
      <Suspense fallback={<div className="card">页面加载中…</div>}>
        <ProjectDetail />
      </Suspense>
    </AppShell>
  );
}

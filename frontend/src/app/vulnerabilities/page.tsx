'use client';

import { Suspense } from 'react';
import AppShell from '../../components/AppShell';
import Vulnerabilities from '../../views/Vulnerabilities';

export default function Page() {
  return (
    <AppShell>
      <Suspense fallback={<div className="card">页面加载中…</div>}>
        <Vulnerabilities />
      </Suspense>
    </AppShell>
  );
}

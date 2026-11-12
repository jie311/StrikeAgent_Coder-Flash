'use client';

import type { ReactNode } from 'react';
import Layout from './Layout';
import { ToastProvider } from './Toast';

export default function AppShell({ children }: { children: ReactNode }) {
  return (
    <ToastProvider>
      <Layout>{children}</Layout>
    </ToastProvider>
  );
}

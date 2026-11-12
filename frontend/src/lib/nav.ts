'use client';

import { usePathname, useRouter, useSearchParams } from 'next/navigation';

export function projectHref(id: string): string {
  return `/projects/detail/?id=${encodeURIComponent(id)}`;
}

export function useNavigate() {
  const router = useRouter();
  return (to: string, opts?: { replace?: boolean }) => {
    const match = to.match(/^\/projects\/(?!new$|detail$)([^/?#]+)/);
    const href = match ? projectHref(match[1]) : to;
    if (opts?.replace) router.replace(href);
    else router.push(href);
  };
}

export function usePathnameSafe() {
  return usePathname() || '/';
}

export function useSearchParamsPair() {
  const params = useSearchParams();
  return [params ?? new URLSearchParams()] as const;
}

export function useProjectId() {
  return useSearchParams()?.get('id') || '';
}

'use client';

import { useEffect, useRef } from 'react';
import { animate } from 'animejs';

export type AnimeHandle = { pause?: () => void; cancel?: () => void; revert?: () => void };

export function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function cancelAnime(anim: AnimeHandle | null | undefined | void) {
  anim?.cancel?.();
  anim?.pause?.();
  anim?.revert?.();
}

/** 短动画挂在元素 ref 上，卸载时取消。减少动态效果时不启动。 */
export function useAnime<T extends HTMLElement>(
  enabled: boolean,
  setup: (element: T) => AnimeHandle | void,
  deps: unknown[]
) {
  const ref = useRef<T | null>(null);
  useEffect(() => {
    const element = ref.current;
    if (!element || !enabled || prefersReducedMotion()) return;
    const anim = setup(element);
    return () => cancelAnime(anim);
    // setup 由调用方随 deps 更新
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return ref;
}

export function animateNumber(
  from: number,
  to: number,
  onUpdate: (value: number) => void
): AnimeHandle {
  const obj = { v: from };
  return animate(obj, {
    v: to,
    duration: 900,
    ease: 'outExpo',
    onUpdate: () => onUpdate(Math.round(obj.v)),
    onComplete: () => onUpdate(to),
  });
}

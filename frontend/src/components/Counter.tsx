import { useEffect, useRef, useState } from 'react';
import { cancelAnime, prefersReducedMotion } from '../lib/useAnime';
import { animate } from 'animejs';

export default function Counter({
  value,
  className,
  animateChanges = true,
}: {
  value: number;
  className?: string;
  animateChanges?: boolean;
}) {
  const [display, setDisplay] = useState(value);
  const displayRef = useRef(value);
  const prevValueRef = useRef(value);
  const animRef = useRef<ReturnType<typeof animate> | null>(null);
  const [reduceMotion, setReduceMotion] = useState(() => prefersReducedMotion());

  useEffect(() => {
    const media = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReduceMotion(media.matches);
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, []);

  useEffect(() => {
    const valueChanged = !Object.is(value, prevValueRef.current);

    if (!animateChanges || reduceMotion) {
      cancelAnime(animRef.current);
      animRef.current = null;
      prevValueRef.current = value;
      displayRef.current = value;
      setDisplay(value);
      return;
    }

    if (!valueChanged) return;

    const obj = { v: displayRef.current };
    prevValueRef.current = value;
    cancelAnime(animRef.current);
    const anim = animate(obj, {
      v: value,
      duration: 900,
      ease: 'outExpo',
      onUpdate: () => {
        const next = Math.round(obj.v);
        displayRef.current = next;
        setDisplay(next);
      },
      onComplete: () => {
        displayRef.current = value;
        setDisplay(value);
      },
    });
    animRef.current = anim;
    return () => {
      cancelAnime(animRef.current);
      animRef.current = null;
    };
  }, [animateChanges, reduceMotion, value]);

  return <span className={className}>{display}</span>;
}

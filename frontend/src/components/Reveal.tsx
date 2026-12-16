"use client";

import { useEffect } from "react";

/**
 * Fades sections in once as they scroll into view. Content is visible without JS and under reduced motion:
 * the hiding class is added only here, and only when motion is allowed.
 */
export default function Reveal() {
  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches || !("IntersectionObserver" in window)) return;
    const root = document.documentElement;
    const els = Array.from(document.querySelectorAll<HTMLElement>("[data-reveal]"));
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add("is-in");
            io.unobserve(e.target); // reveal once; no replay on small scroll reversals
          }
        }
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.08 },
    );
    // Anything already on screen shows at once; only below-the-fold content waits.
    for (const el of els) {
      const r = el.getBoundingClientRect();
      if (r.top < window.innerHeight) el.classList.add("is-in");
      else io.observe(el);
    }
    root.classList.add("reveal-armed");
    return () => {
      io.disconnect();
      root.classList.remove("reveal-armed"); // never leave content hidden on another page
    };
  }, []);
  return null;
}

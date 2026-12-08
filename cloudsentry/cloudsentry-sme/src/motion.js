// Shared animation layer: GSAP plugins, Lenis smooth scrolling and motion helpers.
// Animations only decorate values that are already correct. With reduced motion
// on, or if a tween never runs, the UI still shows the real data.
// Dashboard motion is fast: every UI tween stays under 300 ms (see --dur-3).
import { useEffect, useRef } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { useGSAP } from "@gsap/react";
import Lenis from "lenis";
import "lenis/dist/lenis.css";

gsap.registerPlugin(ScrollTrigger, useGSAP);

export { gsap, useGSAP };

export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

let lenis = null;

// Mount once at the app root. Lenis is driven by GSAP's ticker so scroll position
// and ScrollTrigger stay in step. Reduced-motion users keep native scrolling.
export function useSmoothScroll() {
  useEffect(() => {
    if (reducedMotion()) return undefined;
    const instance = new Lenis({ lerp: 0.22, autoRaf: false });
    const tick = (time) => instance.raf(time * 1000);
    instance.on("scroll", ScrollTrigger.update);
    gsap.ticker.add(tick);
    gsap.ticker.lagSmoothing(0);
    lenis = instance;
    return () => {
      gsap.ticker.remove(tick);
      gsap.ticker.lagSmoothing(500, 33);
      instance.destroy();
      lenis = null;
    };
  }, []);
}

export function scrollToTarget(target, { offset = 0, immediate = false } = {}) {
  if (lenis) {
    lenis.scrollTo(target, { offset, immediate, force: true });
    return;
  }
  const top = typeof target === "number" ? target : target.getBoundingClientRect().top + window.scrollY;
  window.scrollTo(0, top + offset);
}

// Counts an element's text up to `value`. Non-numeric values such as "n/a" are
// written as they are, and the final text is always the exact value given.
export const UI_DURATION = 0.28;

export function useCountUp(ref, value, { suffix = "", duration = UI_DURATION } = {}) {
  const shown = useRef(0);
  useGSAP(() => {
    const el = ref.current;
    if (!el) return;
    if (typeof value !== "number") {
      el.textContent = value ?? "n/a";
      shown.current = 0;
      return;
    }
    const finish = () => {
      el.textContent = `${value}${suffix}`;
      shown.current = value;
    };
    if (reducedMotion() || shown.current === value) {
      finish();
      return;
    }
    const state = { v: shown.current };
    el.textContent = `${Math.round(state.v)}${suffix}`;
    gsap.to(state, {
      v: value, duration, ease: "power2.out",
      onUpdate: () => { el.textContent = `${Math.round(state.v)}${suffix}`; },
      onComplete: finish,
    });
  }, { dependencies: [value, suffix], revertOnUpdate: true });
}

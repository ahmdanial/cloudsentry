# Awwwards submission note: CloudSentry

Draft text and checklist for submitting `cloudsentry-demo.html`. Everything here describes what the page actually does. Do not add claims the project cannot support (see "Before you submit").

## Concept statement

**The Sentry's watch.** CloudSentry is a self-hosted, read-only tool that checks a small business's AWS account for risky settings. The site is built like a survey instrument. Rather than showing a dark-web threat or a glowing shield, one quiet scan beam moves across the page. It reads an account in four lanes (IAM, Storage, Network, Logging). Each resource it passes shows its result: a severity glyph, a pass, or an honest ⊘ "could not check". The story runs in the product's own order: Scan → Detect → Map → Fix → Report. The palette is near-black ink and off-white paper, so the cyan-to-violet beam is the only colour that moves. Severity is always shown with a glyph and a word as well as a colour, so nothing depends on colour alone.

Short version, under 160 characters:
> A survey-instrument site for a read-only AWS checker: one scan beam reads the account, and every result shows its severity, its fix and the controls it maps to.

## Page structure

The page reads as a product page while staying honest. In order: hero (with "Get started free" and proof points), the gap, what you get (six benefits), who it's for (three roles), how it works, the interactive sample, frameworks, security by design, get started (a free, self-hosted plan card and install steps, plus the project status), an FAQ, and a closing call to action. There are no customer logos, testimonials, user counts, prices or accuracy figures, because none exist.

## Three standout interactions

1. **Drag the beam.** In the sample console (section 04), a canvas map shows 19 resources from an illustrative account. As you drag the beam handle, each resource it passes is "read". Its node pings, its findings join the list, and the posture gauge recalculates live. The gauge uses the same weighted formula as the real backend (`scoring.py`). You can also use the arrow keys, which jump from resource to resource and are announced to screen readers. A "Run full sweep" button covers touch users, and a static SVG shows before the script loads. Clicking any node or finding opens a drawer with the rationale, the fix, a copyable CLI command, and the CIS, NIST and ISO controls it maps to.
2. **One finding, five steps.** "How it works" follows a single real check, CS-IAM-002 (root user without MFA), through Scan, Detect, Map, Fix and Report. Each card shows what that step actually produces: the read-only API call and the value it read, the Critical finding, the four controls it maps to, the fix followed by PASS after a rescan, and the report sections. The cards rise in once, in order; with reduced motion they are simply there.
3. **Framework thread tracing.** Section 05 lists all 32 checks next to the 51 controls they map to across CIS AWS v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022. Hovering, focusing or tapping a check draws SVG threads to its controls, and the reverse works too. Direct and supporting mappings use different line styles, and a live readout states the mapping in words. The section is labelled "technical indicators, not an audit".

Also worth mentioning: the scan-lens cursor (fine pointers only), magnetic CTAs, and masked headline reveals. The intro runs on pure CSS, so the largest paint never waits for JavaScript.

## Tech used

- Hand-written HTML, CSS and vanilla JavaScript. No build step, no framework and no CDN: the page opens by double-clicking the file.
- GSAP 3 with ScrollTrigger for scroll-triggered reveals, and Lenis for smooth scrolling. Both are local copies in `cloudsentry-demo-assets/`.
- Canvas 2D for the beam map (DPR-aware, resized with ResizeObserver, lazy-loaded with IntersectionObserver), with an inline SVG fallback.
- Inline SVG for the framework threads and the gauge.
- Self-hosted variable fonts under the SIL Open Font License: Bricolage Grotesque (display and text) and Martian Mono (data and labels). Both use metric-matched fallbacks, so the font swap causes no layout shift.
- Shared design tokens (`branding/tokens.css`), also used by the real React 19 + Vite dashboard.
- The check catalogue on the page is generated from the product's real `checks.yaml` and `frameworks.yaml`, so titles, severities, fixes and mappings match the tool exactly.

**Categories to tick:** Technology, Security, Experimental, Data visualisation, Storytelling, Minimal.

## Measured so far

| Check | Result |
|---|---|
| Largest contentful paint, mobile 375 px, local server, no throttling | 176 ms (the hero paragraph) |
| Cumulative layout shift | 0 |
| Console errors | None |
| Horizontal overflow at 375, 768, 1440, 1920 px | None |
| Reduced motion | Page is static and fully readable; the sample starts fully scanned |
| Text contrast | Meets WCAG 2.1 AA everywhere except the decorative, `aria-hidden` footer wordmark |
| Keyboard | Skip link, visible focus, arrow keys on the beam, Escape closes the drawer and unpins traces, and focus returns to its opener |
| Lighthouse 13.7 (mobile, simulated slow 4G, headless Edge, local static server), three runs after the product sections were added | Performance 92–100 · Accessibility 100 · Best Practices 100 · SEO 100. LCP 1.35–2.45 s, CLS 0. Report: [`results/lighthouse/demo-page-mobile.html`](results/lighthouse/demo-page-mobile.html) |
| Lighthouse, dashboard connect page (production build, same settings) | Performance 100 · Accessibility 100 · Best Practices 100 · SEO 91. LCP 0.76 s, CLS 0.009. SEO loses points only because the SPA serves HTML for `/robots.txt`, which doesn't matter for a tool that only runs on localhost. Report: [`results/lighthouse/dashboard-connect-mobile.html`](results/lighthouse/dashboard-connect-mobile.html) |

## Screenshots and GIFs to capture

Awwwards wants a 1600 × 1200 thumbnail plus desktop and mobile screenshots. Capture them at 1440 or 1920 px wide.

1. **Thumbnail:** the hero, with the full "Know what's exposed." headline, the beam line under it, and the mark. It works without cropping at 4:3.
2. **GIF, about 6 s:** drag the beam from left to right in the sample console. Show the nodes pinging, the findings list filling in, and the gauge needle falling to 34.
3. **Still:** the five "How it works" cards at 1440 px, showing one finding from API call to report.
4. **GIF, about 4 s:** in Frameworks, hover CS-IAM-002, then CS-S3-003, and watch the threads re-route.
5. **Still:** the finding drawer open on `s3://sample-invoices` (S3-002, escalated to Critical), showing the reason line and the CLI command.
6. **Still:** the `vpc/main` ERROR result with the hatched ⊘ style. This shows that the tool reports "could not check" honestly instead of passing it.
7. **Mobile (375 px):** the hero, the console with "Run full sweep", and the findings list.
8. **Optional:** a side-by-side of the real dashboard overview using the same tokens, labelled as the product.

Record GIFs at 2× DPR and keep each one under 8 MB. Use the same browser zoom for every capture.

## Before you submit

- **Keep the honesty labels visible in every capture.** The console must show "Illustrative sample data". The frameworks section must show "technical indicators, not an audit". The status table must say the accuracy and usability evaluations are "Not yet run".
- Don't add customer logos, user counts, testimonials, accuracy figures, or "certified" or "compliant" wording to the submission text.
- Add the public repository URL to the footer and the submission form once the repository is published. The page currently links only to the docs.
- The demo page has to be hosted for judging. Upload `cloudsentry-demo.html` together with `cloudsentry-demo-assets/` and `branding/`, keeping the folder structure.
- Run Lighthouse again on the hosted URL. Real hosting adds network latency that a local server doesn't have.

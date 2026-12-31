# WebSlither — Known Limitations

## Issue 2: Reddit JS-Rendered Content

**Status:** Documented, fix deferred

**Symptom:** `browser.fetch("https://www.reddit.com")` returns status 200 with a valid
title, but `page.links()` returns 0 (or only 5 bootstrap links). The raw HTML body
is correct (~80 KB), but the post list is entirely absent.

**Root cause:** Reddit's post list is injected by JavaScript after the initial page load.
WebSlither parses the static HTML and finds only the 5 `href` attributes in the
bootstrap HTML — they point to JS bundles, not to actual posts. The real content
appears in the DOM only after the JS engine executes the page's scripts and mutations
occur.

WebSlither **does** have a JS engine (QuickJS) and can execute inline scripts and
fetch+execute external scripts (`run_page_scripts()`), but `browser.fetch()` does not
call this path. The fetch flow is: HTTP → parse HTML → parse DOM → return Page. No
JS execution.

**Workaround:** Use the browser's JS engine directly:

```python
# Option A: Use the browser_exec tool (full JS browser)
# Navigate to Reddit, let JS populate the DOM, then extract links
```

**Future fix (low priority):** Add `fetch_and_run_scripts()` to `browser.fetch()` that:
1. Parses HTML into DOM
2. Extracts and fetches external `<script src="...">` resources
3. Executes all scripts (inline + external) to populate the DOM
4. Re-walks the DOM for links/forms/text

This would make WebSlither handle Reddit, Pinterest, and similar SPA-first sites
without a separate browser tool, at the cost of additional fetches and JS execution time.

---

## Issue 1 (Resolved): Amazon CAPTCHA / Bot Detection

**Status:** Mitigated via `resolve_challenge_page()` loop

**Symptom:** `browser.fetch()` on Amazon's landing page returns HTTP 503 with a ~2.4 KB
JS challenge interstitial, not the real page content.

**Root cause:** Amazon detects the headless Rust HTTP client and serves a JS challenge
page. The challenge resolves after JS executes (sets a cookie, then redirects), but
the static fetch client skips JS execution entirely.

**Fix:** `resolve_challenge_page()` detects challenge pages (status 503/202/4xx + small
body with `<script>` tags), runs inline + external scripts, syncs JS cookies back to
the browser jar, and re-fetches — up to 5 times with progress detection. This handles
Amazon's CloudFront JS challenge.

**Residual:** Amazon may still block some requests if it correlates the JA3 fingerprint
with headless behavior or detects missing browser-typical timing.

---

## Issue 3 (Resolved): Fetch vs Browser Mismatch on Amazon

**Status:** Fixed

**Symptom:** The same Amazon URL returns ~2,214 bytes (CAPTCHA) via the Rust HTTP client
but ~810 KB (full search results) via a full browser with JS.

**Root cause:** The Rust HTTP client received the CAPTCHA page (Issue 1) because it
didn't execute JS. After adding `resolve_challenge_page()`, the mismatch is resolved
for pages where the JS challenge is the only blocker.

**Residual:** Amazon may serve different content to the same JA3 profile depending on
timing, cookies, and behavioral signals. This is an anti-bot concern, not a
WebSlither bug.

---

## Non-Goals (by design)

- **Full CSS rendering:** WebSlither does not have a CSS layout engine. CSS selectors
  are supported for DOM queries, but no visual rendering exists.
- **Extension system:** No Chrome/Firefox extension API.
- **GUI/window management:** Headless only.
- **Video/audio playback:** The JS engine can parse HTML with media tags but does not
  decode or play them.
- **CAPTCHA visual solving:** JS challenge resolution is script-based (sets cookies,
  follows redirects). Visual CAPTCHAs (reCAPTCHA, hcaptcha) require a full browser
  with JS execution.

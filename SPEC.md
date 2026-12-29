# WebSlither — Project Specification

## Overview

WebSlither is a stealth HTTP browser written in Rattle. It presents a convincing
browser identity at every detection layer while exposing raw page data to AI
agents through a clean programmatic API.

## Goals

1. **Bypass anti-AI detection**: TLS, HTTP, and behavioral fingerprints match a
   real Chrome/Firefox installation.
2. **Extract structured data**: HTML parsing, DOM traversal, CSS selectors, text
   extraction — no screenshots needed for most sites.
3. **Evaluate JavaScript**: Sites that require JS execution can get rendered output.
4. **Agent-friendly API**: Fetch a URL, get back a structured representation of
   the page (headings, links, forms, tables, text).

## Non-Goals

- Full rendering (no CSS layout engine)
- Extension system
- GUI / window management
- Video/audio playback

## Design

### Fingerprint Module

Generates browser-consistent fingerprints:

- TLS ClientHello with Chrome/Firefox cipher ordering
- HTTP headers that match the fingerprint
- navigator properties for JS-based detection

Fingerprint profiles are configurable:
- `chrome_120` (default — matches Chrome 120 on Linux)
- `chrome_121`
- `firefox_121`
- `firefox_122`

### HTTP Module

Async HTTP client using:
- Custom TLS fingerprint (via rustls or openssl)
- Browser-consistent header set
- Cookie jar
- HTTP/2 support
- Redirect following

### DOM Module

HTML5-compliant parser:
- DOM tree construction
- CSS selector matching
- Text extraction (headings, links, forms, tables)
- Form field identification
- Link extraction

### JS Module

JavaScript evaluation for sites that require it:
- Embedded QuickJS engine
- navigator-like object (with fingerprint spoofing)
- DOM access (limited — just enough for common patterns)

### Agent Module

Clean API for agents:
- `fetch(url)` → Page object
- `Page.html()` → raw HTML
- `Page.text()` → extracted text
- `Page.links()` → list of link URLs and text
- `Page.forms()` → list of forms with fields
- `Page.find(selector)` → DOM nodes matching selector
- `Page.evaluate(js)` → JS evaluation result

## Build

Requires:
- Rattle (at /usr/local/bin/rattle)
- Bazelisk
- rustc with musl target

```bash
cd /home/bross/projects/webslither
bazel build //...
```

## Project Structure

```
webslither/
├── README.md
├── MODULE.bazel
├── BUILD.bazel
├── rattle/             # Rattle language (local dependency)
│
├── fingerprint/
│   ├── BUILD.bazel
│   ├── src/
│   │   ├── client_hello.rs    # JA3/JA4 fingerprint generation
│   │   └── profile.rs         # Fingerprint profile definitions
│   └── specs/
│
├── http/
│   ├── BUILD.bazel
│   ├── src/
│   │   ├── client.rs          # Async HTTP client
│   │   ├── headers.rs         # Header generation
│   │   └── cookies.rs         # Cookie jar
│   └── specs/
│
├── dom/
│   ├── BUILD.bazel
│   ├── src/
│   │   ├── parser.rs          # HTML5 parser
│   │   ├── node.rs            # DOM node tree
│   │   ├── selector.rs        # CSS selector matching
│   │   └── text.rs            # Text extraction
│   └── specs/
│
├── js/
│   ├── BUILD.bazel
│   ├── src/
│   │   ├── engine.rs          # QuickJS engine wrapper
│   │   └── navigator.rs       # navigator-like object
│   └── specs/
│
└── agent/
    ├── BUILD.bazel
    ├── src/
    │   ├── browser.rs         # Browser struct
    │   ├── page.rs            # Page object
    │   └── errors.rs          # Error types
    └── specs/
```

## Rattle Proofs Strategy

Start with Rust dialect for speed, then prove correctness-critical parts:

1. **TLS fingerprint generation** (fingerprint/) — proved. Every byte must match
   the real browser exactly.
2. **HTTP/1.1 state machine** (http/) — proved. Protocol correctness is essential.
3. **DOM tree invariants** (dom/) — proved. Node relationships must be valid.
4. **CSS selector matching** (dom/) — proved. Selectors must behave correctly.
5. **Cookie parsing** (http/) — proved. Cookie rules are complex.
6. **JS engine wrapper** (js/) — Rust dialect OK; the engine itself is untrusted.
7. **Agent API** (agent/) — Rust dialect OK; correctness comes from tested deps.

## Status

Project creation — 2026-12-25.
No code written yet. Awaiting approval to begin implementation.

# WebSlither

A stealth HTTP browser for AI agents. Presents a convincing browser identity
(TLS fingerprint, HTTP headers, navigator properties) while parsing HTML, CSS,
and JavaScript directly — no screenshot needed.

## Problem

Most websites that sell things have anti-AI features that detect and block
autonomous browsing agents. Detection vectors include:

- TLS fingerprint (JA3/JA4) — the order and content of the ClientHello message
- HTTP headers (User-Agent, sec-ch-ua, Accept-Encoding)
- Navigator properties (webdriver, CDP traces, headless brand)
- WebGL/Canvas output
- Input timing and behavioral analysis

Current AI agents work around this by loading a page and taking a screenshot,
then using image analysis to read what is displayed. This is slow (seconds per
page), expensive (vision API calls), and loses structured data (forms, links,
tables).

## Solution

WebSlither pretends to be a real Chrome/Firefox browser at every detection layer
while exposing raw page data to the agent:

- TLS fingerprint that matches a real Chrome ClientHello
- HTTP headers that match what Chrome sends
- Navigator properties that pass fingerprintjs checks
- Full HTML parser with DOM traversal and CSS selector support
- JavaScript evaluation (for sites that require it)
- Cookie and session management
- Configurable fingerprint profiles (Chrome 120, Firefox 121, etc.)

## Architecture

```
webslither/           # Bazel workspace root
├── rattle/           # Rattle language (local path)
├── BUILD.bazel       # Workspace rules
├── MODULE.bazel      # Bazel module (rattle dep)
│
├── fingerprint/      # TLS fingerprint generation
│   └── src/
│       ├── client_hello.rs    # JA3/JA4 fingerprint
│       └── profile.rs         # Chrome/Firefox fingerprint profiles
│
├── http/             # Stealth HTTP client
│   └── src/
│       ├── client.rs          # Async HTTP client with fingerprint
│       ├── headers.rs         # Browser-consistent header generation
│       └── cookies.rs         # Cookie jar
│
├── dom/              # HTML/CSS parser
│   └── src/
│       ├── parser.rs          # HTML5 parser
│       ├── node.rs            # DOM node tree
│       ├── selector.rs        # CSS selector matching
│       └── text.rs            # Text extraction (headings, links, forms)
│
├── js/               # JavaScript evaluation
│   └── src/
│       ├── engine.rs          # Embedded JS engine (quickjs or quickjs-rs)
│       └── navigator.rs       # navigator-like object for fingerprint spoofing
│
└── agent/            # Agent-facing API
    └── src/
        ├── browser.rs         # Main Browser struct
        ├── page.rs            # Page object (DOM, JS, cookies)
        └── errors.rs          # Error types
```

## Building

Requires Rattle (installed at /usr/local/bin/rattle) and Bazelisk.

```bash
cd /home/bross/projects/webslither
bazel build //...
```

## Design Principles

1. **Correctness where it counts**: TLS fingerprint and protocol handling are
   proved in Rattle. The parser and JS engine can start in Rust dialect.
2. **Stealth first**: Every byte sent over the wire matches a real browser.
3. **Agent-friendly**: Clean API for fetching, parsing, and extracting data.
4. **Extensible**: New fingerprint profiles add a config file.

## Status

Project creation — 2026-12-25.

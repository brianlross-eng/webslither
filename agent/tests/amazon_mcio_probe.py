#!/usr/bin/env python3
"""Save Amazon MCIO search results for inspection."""
import sys, os, urllib.request

url = "https://www.amazon.com/s?k=MCIO+PCIe+16x+to+PCIe+16x+setup+riser+card+cable"
req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"})
resp = urllib.request.urlopen(req, timeout=30)
data = resp.read()
decompressed = data  # ureq handles decompression

# Write to file
path = os.path.join(os.path.dirname(__file__), "amazon_mcio_search.html")
with open(path, "wb") as f:
    f.write(decompressed)

print(f"HTML length: {len(decompressed)} bytes")
print(f"Saved to: {path}")

# Try to find <title> in raw bytes
text = decompressed.decode('utf-8', errors='replace')
title_start = text.find('<title')
if title_start >= 0:
    title_end = text.find('>', title_start)
    if title_end >= 0:
        tag = text[title_start:title_end+1][:120]
        print(f"Title tag start: {title_start}")
        print(f"Title tag content: {tag}")
    else:
        print(f"Title tag started at {title_start} but no closing >")
else:
    print("No <title> tag found in HTML")

# Find <a href= patterns
import re
links = re.findall(r'<a\s[^>]*href=["\']([^"\']*)["\']', text)
print(f"Raw <a href> matches: {len(links)}")
for l in links[:10]:
    print(f"  href={l}")

# Check for title element in DOM-like structure
title_match = re.search(r'<title[^>]*>(.*?)</title>', text, re.DOTALL)
if title_match:
    print(f"Title text: {title_match.group(1).strip()[:200]}")
else:
    print("No <title>...</title> pair found")

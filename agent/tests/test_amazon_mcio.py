#!/usr/bin/env python3
"""Test WebSlither Amazon shopping for MCIO PCIe 16x setup."""
import sys
sys.path.insert(0, '/home/bross/projects/webslither')

from agent.src.browser import Browser
from agent.src.page import Page

async def test_amazon_search():
    browser = Browser(verbose=True)
    
    # Test 1: Direct Amazon search URL
    url = "https://www.amazon.com/s?k=MCIO+PCIe+16x+to+PCIe+16x+setup+riser+card+cable"
    page = await browser.fetch(url)
    
    print(f"URL: {page.url}")
    print(f"Status: {page.status}")
    print(f"HTML length: {len(page.raw_html) if hasattr(page, 'raw_html') else 'N/A'}")
    print(f"Title: {page.title}")
    print(f"Links found: {len(page.links) if hasattr(page, 'links') else 'N/A'}")
    
    # Extract text content
    if hasattr(page, 'text'):
        text = page.text[:5000] if len(page.text) > 5000 else page.text
        # Look for price patterns and product titles
        import re
        # Find dollar amounts
        prices = re.findall(r'\$\d+\.?\d*', text)
        print(f"\nPrices found in page text: {prices[:20]}")
        
        # Find MCIO or PCIe related content
        lines = text.split('\n')
        mcio_lines = [l.strip() for l in lines if 'MCIO' in l.upper() or 'PCIe' in l or 'riser' in l.lower() or '16x' in l]
        if mcio_lines:
            print(f"\nMCIO/PCIe related lines ({len(mcio_lines)} found):")
            for line in mcio_lines[:30]:
                if line:
                    print(f"  - {line[:200]}")
    
    # Also check for any product-like patterns
    if hasattr(page, 'links'):
        print(f"\nSample links ({len(page.links)} total):")
        for link in page.links[:10]:
            if 'mcio' in link.lower() or 'pcie' in link.lower() or 'riser' in link.lower() or '16x' in link.lower() or 'mpe' in link.lower():
                print(f"  {link}")
    
    return page

if __name__ == "__main__":
    import asyncio
    try:
        result = asyncio.run(test_amazon_search())
        print(f"\n=== TEST COMPLETE ===")
    except Exception as e:
        print(f"ERROR: {e}")
        import traceback
        traceback.print_exc()

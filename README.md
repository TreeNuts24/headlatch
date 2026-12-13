# Headlatch

Latch down your HTTP headers.

Headlatch grades the security headers of a live URL, or of headers you paste from `curl -I`. The grade starts at 100. Penalties apply first. Bonuses apply only if the score is still 90 or higher. The result is clamped from 0 to 145 and mapped to a letter from A+ to F. The rubric is Headlatch's own, inspired by Mozilla Observatory, SecurityHeaders.com, and the OWASP Secure Headers Project. It is not a penetration test.

## What you can do

- Scan a URL or paste a response, including multi-hop `curl -IL` output.
- Open a sample with no typing, including `/?sample=legacy-saas`.
- Read every finding: evidence, why it matters, a short fix, and a reference.
- Compare two results, build a Content Security Policy, and copy fixes for Nginx, Apache, Vercel, Cloudflare Workers, Next.js, and Express.
- Export Markdown or JSON, or print a summary. History stays in this browser.

## How scanning stays safe

The live scan runs on the server. It resolves DNS before connecting, rejects private and metadata addresses, pins the connection to a checked address, and repeats that check on every redirect. It does not forward your cookies, does not accept custom request headers, and does not return the response body. Paste mode never leaves the browser.

Scan only sites you own or have permission to test.

## Run

```bash
npm run dev
npm run typecheck
npm test
npm run test:e2e
npm run test:a11y
npm run privacy:scan
npm run qa
```

`npm run build` produces the Vercel output. There is no account system and no database for scan results.

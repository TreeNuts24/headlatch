# Benchmark notes

Headlatch borrows ideas from five public header tools and does not copy their code, branding, or wording.

## Mozilla Observatory

Taken: a documented score that starts at 100, penalties before bonuses, bonuses only once the base score is still high, a letter table from A+ to F, and a page that explains each test. Improved: bonuses require a post-penalty score of at least 90, the clamp is 0–145, and every finding carries the exact header text plus a fix you can generate.

## SecurityHeaders.com

Taken: one large letter, a raw header table, a present-versus-missing read, fast results, and a lighter penalty for `unsafe-inline` in `style-src` than in `script-src`. Improved: the letter links to the rubric, and the same view works offline on pasted `curl` output.

## Google CSP Evaluator

Taken: directive-level CSP parsing, severity, and bypass notes for wildcards, `data:`, `http:`, missing `object-src` / `base-uri` / `script-src`, and `unsafe-inline` being neutralized by a nonce or hash with `strict-dynamic`. Improved: multiple CSP headers are intersected, and the same parser drives the CSP builder.

## Hardenize

Taken: grouped categories (transport, headers, cookies, redirects) and the idea of looking again later. Improved: history and compare stay on the device. There is no account and no server-side timeline.

## Webbkoll and OWASP Secure Headers

Taken: an honest limit on what one request can see, a cookie and privacy lens, recommended values, and a call-out for deprecated headers such as HPKP, Expect-CT, and X-XSS-Protection. Improved: Webbkoll-style limits are on the result itself, and OWASP-style advice is turned into six platform snippets from the gaps in that scan.

## What none of them combine

Live scan and offline paste, one-click fictional samples, before/after compare with text labels (not color alone), a CSP builder that reuses the analyzer, remediation for six platforms, and Markdown, JSON, and print export with no tracking.

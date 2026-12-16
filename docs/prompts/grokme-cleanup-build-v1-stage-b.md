# grok.me cleanup: build prompt v1, Stage B ("de-Grok" PR per repo)

**For:** Dex Halloran · **From:** Juno Calder · **QA:** Vera Stroud · **Approver for anything live:** Zigh
**Version:** v1, Dec 14, 2026. Index: `grokme-cleanup-build-v1.md`. Previous: `grokme-cleanup-build-v1-stage-a.md`.
**One "de-Grok" PR per repo**, for all six repos: zighresume (hub, on `resume-v3`), sirenlog, pentledger, headlatch, kanquill, glossrow.

---

## 1. Goal
Once live on zighresume.com, none of the six sites is attached to Grok. That means:
- No grok.me or og.grok.me references.
- No requests to grok.com.
- No "Built with Grok" text.
- No `/__grok/` manifest or icons.
- No leftover Grok Build template code that calls Grok platform services.

Each site gets its own manifest and icon set. The build must work on plain Vite plus Vercel, with no Grok tooling. Hosting stays on Zigh's own Vercel and Cloudflare accounts.

## 2. Audience
Recruiters and hiring managers. A security-minded reviewer who opens dev tools and sees a grok.com script, or a 400-day Grok cookie, on a site that says "no third-party requests" will count it against Zigh.

## 3. What is attached to Grok today (evidence from Dec 14, 2026, about 8:07–8:20 PM CT)
| Item | Where | Evidence |
|---|---|---|
| `<script src="https://grok.com/grok-app-builder/extensions.js" defer>` | Live HTML of all six zighresume.com hosts | Loaded on every page. The response sets `grok_device_id` on `.grok.com` with `Max-Age=34560000` (400 days), HttpOnly, Secure. The script also contains Remix banner code. Injected by `scripts/grok-pwa-shared.mjs` (`GROK_EXTENSIONS_SCRIPT_SRC`, around line 203 or 190). |
| Privacy statements contradicted | Sirenlog `/about`: "There are no cookies, no analytics, and no third-party requests." Headlatch: "does not use tracking cookies or analytics." | The grok.com request happens anyway. |
| `<link rel="manifest" href="/__grok/manifest.webmanifest">` | All six | The manifest says `"name": "Grok App"`, `"short_name": "Grok App"`, with background and theme `#000000`. |
| `<link rel="apple-touch-icon" href="/__grok/icon-180.png">`, `public/__grok/**` | All six | Includes `public/__grok/install/**` with `logo-grok.svg`. `/__grok/install` returns 404 live. |
| Grok meta tags on the grok.me copies | `grok-project-id`, `grok:app_id` | Only on `*.grok.me` copies. Confirm they're absent on zighresume.com hosts. |
| `og:image` on `og.grok.me` | Four apps | Fixed in Stage A. Stage B removes the fallback code path. |
| Grok PWA plugin | `vite.config.ts` lines 10 and 167: `import { grokPwaPlugin } from "./scripts/grok-pwa-plugin.mjs"`, `grokPwaPlugin()`. Plus `scripts/grok-pwa-*`, `server/middleware/grok-pwa.ts`, `server/virtual-grok-og-identity.d.ts`. | Template build plumbing. |
| Preview bridge | `src/lib/preview-host-bridge.ts`, `src/components/preview-host-bridge.tsx`, `src/lib/preview-embedder-origin.ts`, mounted in `__root.tsx` | Ships Grok host allowlists into the client bundle. Every site's live JS bundle contains `grok.com`, `grok-sandbox.com`, `grokgsac.com` and `grok:connector-token-ready`. |
| Auth and connector template code | `src/lib/auth/**`, `src/lib/app-data/**`, `migrations/auth/0001_auth.sql`, `scripts/check-auth-invariant*`, dependencies `better-auth`, `@electric-sql/pglite`, `kysely`, `pg`, `jose` | `AuthProvider` is mounted in every `__root.tsx`. Outside those folders, only `__root.tsx` imports them. `src/lib/db.ts` is used by auth. References `auth.grok.me`, `gate.grok.me` and `connectors.grok.me`. `.grok/app-env.json` in every repo sets `VITE_AUTH_ENABLED: false` and `deploy.database: false`, which suggests auth and the database are off. Dex confirms. |
| Env helper | `scripts/with-app-env.mjs` reads `.grok/app-env.json` | Used by dev, build and preview scripts. |
| Template docs | `.grok/**` (skills, references, status, preview logs) | Not served, but part of the repo. |
| Sirenlog local draft | `server/middleware/00-strip-grok-extensions.ts` (added in local commit `30fd240`) | Strips the script after injection. Stage B removes the injection itself, so this workaround shouldn't ship. |

## 4. Changes (every repo)
1. **Remove the grok.com extensions script at its source.** Delete the injection in the plugin or shared script, or remove the plugin (item 3). Don't ship a stripping middleware. The fix must live in repo code, so a later Grok Build export doesn't quietly put it back. Add a CI or test check that fails if `extensions.js` or `grok.com` appears in built HTML. Removing it is a must-fix in **every** repo's de-Grok PR, not just Sirenlog's.
2. **Own manifest per site.** Replace `/__grok/manifest.webmanifest` with `/manifest.webmanifest`, served as `application/manifest+json`:
   - `name` and `short_name`: see the table below.
   - `id`, `start_url` and `scope`: `/`.
   - `display`: `standalone`.
   - `lang`: `en`.
   - `theme_color` and `background_color`: from the table.
   - `icons`: `/icons/icon-192.png`, `/icons/icon-512.png`, and `/icons/icon-maskable-512.png` with `"purpose": "maskable"`.
   - `description`: the site's own meta description.
3. **Own icons per site.** Each site gets its own monogram or glyph icon, taken from its existing favicon and drawn in its own accent color. Juno built them with code (SVG rendered to PNG with headless Chromium), not AI. Copy `/workspace/bots/webdev-team/assets/icons/<site>/` into `public/icons/`, plus `public/apple-touch-icon.png` (the 180 px file, renamed). Keep each site's existing `favicon.svg`. Add `favicon.ico` where missing. Update the head links: `rel="manifest"`, `apple-touch-icon`, `icon`. Delete `public/__grok/`.
4. **Remove the Grok PWA plugin and the og.grok.me fallback.** Move any head tags the plugin added and the site still needs (OG, Twitter, icons, theme-color, apple meta) into the app's own route head or root head. Serve OG images only from the site's own `/og.jpg`. The four Stage A apps serve their own `/og.jpg`. The hub and Gloss Row keep whatever share image they serve today, unchanged (D5 puts new cards for them in the backlog). If a Stage A app has no `og.jpg`, that's a bug, not a reason to fall back to og.grok.me.
5. **Remove the preview bridge** (`PreviewHostBridge`, `preview-host-bridge`, `preview-embedder-origin`) and its tests, unless Dex finds the production site depends on it. None is expected, because it only acts when framed by a Grok embedder.
6. **Remove unused auth and connector code:** `src/lib/auth/**`, `src/lib/app-data/**`, their tests, `AuthProvider` in `__root.tsx`, `migrations/auth/**`, `scripts/check-auth-invariant*`, and the `check:auth` script. Then remove dependencies nothing else uses: `better-auth` (this also clears the better-auth advisory), and `@electric-sql/pglite`, `kysely`, `pg` and `jose` if nothing else imports them. **If any app genuinely depends on auth, a database or connectors, don't remove it blindly.** Flag it with evidence and propose a replacement plan.
7. **Env helper and build scripts.** `.grok/app-env.json` holds only `VITE_AUTH_ENABLED: false` and `deploy.database: false`. Once auth is removed, point `dev`, `build` and `preview` straight at `vite` and delete the helper. Also change the template `dev` script, which uses `--host 0.0.0.0`, to bind to localhost, in line with 1.8.5. The `build` script also runs `db:migrate`, which skips when `DATABASE_URL` is unset. Remove it if nothing uses the database.
8. **`.grok/` template docs.** Recommend removing the folder from the repos, since it's Grok Build tooling and not site code. It's Zigh's repo, so list it in the PR description for his call rather than deleting it silently.
9. **Keep `nitro` / TanStack Start server output working on Vercel** without the Grok middleware. Dex confirms the Vercel output still builds and serves.

### Manifest values per site
| Site | `name` | `short_name` | `theme_color` | `background_color` (light bg token) |
|---|---|---|---|---|
| zighresume.com (hub) | Zigh Rountree-Custer · Resume | Zigh | #071422 | #071422 (the hub is dark navy) |
| sirenlog | Sirenlog | Sirenlog | #8d4318 | #f3efe4 |
| pentledger | Pentledger | Pentledger | #0f5e59 | #f3f1eb |
| headlatch | Headlatch | Headlatch | #0f5f5c | #f6f7f8 |
| kanquill | Kanquill | Kanquill | #0e4f4a | #f4f1ea (`--bg` in `src/styles.css`) |
| glossrow | Gloss Row | Gloss Row | #145C42 | #f3efe6 (`--canvas` in `src/styles/theme.css`) |

Theme colors come from each site's live `<meta name="theme-color">`, and the hub and Gloss Row values from their favicons. Backgrounds come from each site's CSS tokens.

## 5. Acceptance criteria (Stage B: B-01 to B-16)
- **B-01** Given the production build output of each repo (`.vercel/output` or the equivalent build folder, inspected locally and never committed), when Vera searches every text file (HTML, JS, CSS, JSON, webmanifest, txt, xml) for `grok`, case-insensitive, then there are **zero hits**. The only exception is resume-hub content that mentions Grok as a skill, and none exists today.
- **B-02** Given each live or preview page of each site, including 404s, robots.txt, sitemap.xml, the manifest and response headers, then a case-insensitive search for `grok` returns zero hits, with the same hub exception.
- **B-03** Given each site loaded in a fresh browser profile with Playwright, when Vera records the network log from navigation until network idle plus 4 seconds, then there are **zero third-party requests**: no request to any host other than the site's own. The hub currently also loads `fonts.googleapis.com` and `fonts.gstatic.com`. Those are a separate backlog item (self-hosted fonts), so on the hub Vera records them and B-03 fails only on other third-party hosts.
- **B-04** Given the same fresh load, then **no third-party cookies are set**. Specifically, no `grok_device_id` and no cookie on any `grok.com` or `grok.me` domain appears in the browser cookie jar or in any `Set-Cookie` response header.
- **B-05** Given each site, then `/manifest.webmanifest` returns 200 as `application/manifest+json`, its `name` and `short_name` match the table, its colors match the table, and it references icons that all return 200. No page links to `/__grok/`.
- **B-06** Given `/__grok/manifest.webmanifest`, `/__grok/icon-180.png` and `/__grok/install`, then each returns 404.
- **B-07** Given each site's head, then `apple-touch-icon` points to the site's own 180×180 icon, the favicon is the site's own, and the icons match Juno's files byte for byte.
- **B-08** Given the rendered page text of each site, then it contains no "Built with Grok", "Created with Grok" or Remix banner, at desktop and at 375 px mobile width. The extensions script adds mobile chrome, so check mobile too.
- **B-09** Given each repo after the PR, then `package.json` no longer lists `better-auth` unless a flagged dependency requires it, and `npm audit` shows no better-auth advisory.
- **B-10** Given a clean checkout, when Dex runs `npm ci && npm run build` with no Grok tooling or environment, then the build succeeds, and the Vercel output serves every route with the same status codes as before.
- **B-11** Given the repo's test suite, then it passes. Tests for removed template code are removed with it, and no test still expects grok.me URLs or `extensions.js`.
- **B-12** Given each site, then Stage A results still hold: canonicals, robots, sitemaps, and self-hosted `og:image` and `twitter:image`.
- **B-13** Given each site, then core flows still work: hub navigation and terminal, Sirenlog triage, Pentledger report and calculator, Headlatch scan and samples, Kanquill board and local persistence, Gloss Row booking. Playwright shows zero console errors.
- **B-14** Given Lighthouse mobile on each home page, then Performance is ≥ 90 and SEO, Accessibility and Best Practices are 100. Record the before and after JS size.
- **B-15** Given the guardrail scan, then it passes on all project sites, with no GitHub or Source footer links.
- **B-16** Given any Grok platform dependency Dex found that an app genuinely needs, then it's listed in the PR with evidence and a proposed replacement, and not silently kept or removed.

## 6. Guardrails (project sites, verbatim from manual 1.8.6)
- **Author:** "Built by Zigh Ghaykub."
- **Contact:** only **zghaykub@gmail.com**. The resume link is **https://zighresume.com**.
- **Never on project sites:**
  - A phone number.
  - CompTIA, Security+, Sec+ or SY0-701.
  - Any VA, medical or military detail.
  - Real names of other people.
  - AI stock photos.
  - Dead links.
  - A Source or GitHub link in the footer.
- **Data:** fictional, labeled as a portfolio concept. Security tools use lab-safe or defanged data with an ethics note.
- **Exception: zighresume.com (the hub)** keeps "Zigh Rountree-Custer" and the Marine details, and may link his GitHub profile.

## 7. Quality and QA requirements
Same as Stage A section 9: type check, lint, format, tests and build clean; no high or critical advisories; Lighthouse team bars; axe 0 in light and dark; Playwright at 375, 768 and 1280 px plus 320 px; zero broken links; zero console or network errors. Also: no third-party runtime requests that aren't in the spec (1.7), which is now zero apart from the hub's Google Fonts backlog item.

## 8. Technical constraints
- Keep TanStack Start, Vite and Vercel. Removing the Grok plugin must not change the rendering mode. If a route was prerendered, it stays prerendered.
- Removing dependencies must update the lockfile, and the lockfile stays committed.
- The hub Stage B PR builds on `resume-v3`, like Stage A.
- Deploys follow the deploy plan Zigh approves (Stage A section 10). The Vercel projects aren't connected to GitHub yet, as reported by the team.

## 9. Do not
- Do not commit `.vercel/output`, `.env*` or any secret.
- Do not deploy to production, merge, or change Vercel, Cloudflare, DNS or GitHub settings without Zigh's explicit approval.
- Do not add GitHub or Source footer links.
- Do not touch `zighresumev2` (D6) or the GitHub homepage fields (D7).
- Do not ship a middleware that strips the Grok script after injection. Remove the injection.
- Do not remove auth, database or connector code that an app actually uses. Flag it instead.
- Do not change hosting away from Zigh's own Vercel and Cloudflare accounts.
- Do not edit Juno's icon or card files.

## 10. PR order
1. **Sirenlog.** Its privacy page promises no third-party requests, so it's the most visible contradiction.
2. **Headlatch.**
3. **Hub** (on `resume-v3`).
4. **Pentledger.**
5. **Kanquill.**
6. **Gloss Row.**

Do the first repo as a pilot. Vera reviews it fully, and Dex reuses the pattern for the rest.

## 11. Required final summary from Dex (real outputs only)
For each repo, paste:
- Branch, base and SHA.
- `tsc`, lint, format, unit, e2e and build exit codes.
- `npm audit` before and after, and the list of removed dependencies.
- The grep output for `grok` over the build output, with hit counts.
- The grep output for `grok` over served HTML, headers, manifest, robots and sitemap.
- The Playwright network log of third-party requests, and the cookie jar.
- Manifest JSON and icon status codes.
- Status of the `/__grok/*` paths.
- Lighthouse and axe results.
- The guardrail scan.
- Confirmation that no `.vercel/output` is tracked.
- Any flagged real dependency, with its replacement plan.
- Anything not done, and why.

## 12. Pending for Zigh (not in this build)
- **D6:** what happens to `TreeNuts24/zighresumev2`. It still has the grok.me fallback and tracks `.vercel/output`.
- **D7:** changing the GitHub repo homepage fields from `*.vercel.app` to the zighresume.com hosts.
- **Merging `resume-v3`** into the hub's `main`.
- **Approving the deploy plan**, including whether to connect the Vercel projects to the GitHub repos.
- **Each production deploy.**
- **Redirecting the old `*.grok.me` hosts**, pending until the new sites are verified.
- **Whether to delete `.grok/` template docs** from the repos.
- **LinkedIn bio and message templates** that mention zighresume.grok.me: Claire drafts, Zigh posts.

# grok.me cleanup: build prompt v1, Stage A (SEO, share images, READMEs, Gloss Row footer)

**For:** Dex Halloran · **From:** Juno Calder · **QA:** Vera Stroud · **Approver for anything live:** Zigh
**Version:** v1, Dec 14, 2026. Index: `grokme-cleanup-build-v1.md`. Next: `grokme-cleanup-build-v1-stage-b.md`.
**Open tonight** as one draft PR per repo. Nothing goes live without Zigh's approval.

---

## 1. Goal
Remove every grok.me dependency that search engines, link previews and visitors can see on the six zighresume.com hosts, and fix the related SEO gaps. Specifically:
- Canonicals point to each page's own zighresume.com URL.
- robots.txt and sitemaps list only zighresume.com URLs.
- The four apps get self-hosted, real-screenshot share images.
- READMEs point to zighresume.com.
- The Gloss Row GitHub footer link is gone.

Stage B then removes the remaining Grok platform attachments.

## 2. Audience
Recruiters and hiring managers for web-dev roles, who arrive from LinkedIn, GitHub or the hub and judge the work in about 10 seconds. Link previews are often their first impression.

## 3. Starting point
- Work on the existing local branches `fix/grokme-cleanup` in `/workspace/audit-repos/<repo>`. Dex committed one local Stage A commit per repo at 8:23 PM CT on Dec 14 (zighresume `77afe22`, sirenlog `30fd240`, pentledger `5c6801d`, headlatch `e786c60`, kanquill `a0fc523`, glossrow `a04b93e`). None is pushed. Keep that work and finish it against this prompt.
- **Hub:** the branch must be based on `origin/resume-v3`, which already changes the canonical fallback to `"zighresume.com"`. It currently is: HEAD `7d5ec5a`, and `resume-v3` is an ancestor. `resume-v3` is waiting on Zigh's approval to merge, so the hub PR targets `resume-v3` or follows it. Don't rebase the hub work onto `main`, because that would drop the resume-v3 changes.
- Don't rewrite `attachments/*prompt*.txt`. Those are historical build prompts. The local commits on the hub, Sirenlog and Pentledger reword those files (for example, "NOT grok.me" became "never the old preview host"). Restore the original attachment files on those three branches before opening the PR, for example with `git checkout <base> -- attachments/`.

## 4. Changes per repo, with acceptance criteria

Criteria are numbered across both stages. Stage A covers A-01 to A-21.

### 4.1 Hub: `TreeNuts24/zighresume` (on `resume-v3`)
Changes:
1. Confirm `shareHost()` in `src/routes/__root.tsx` falls back to `"zighresume.com"`.
2. **Per-route canonicals.** Today every route declares `https://<host>/`. Each indexable route declares its own URL: `/`, `/about`, `/experience`, `/education`, `/skills`, `/certifications`, `/labs`, `/contact`. 404 pages get no canonical and `noindex`. `og:url`, where emitted, matches the canonical.
3. Add `public/sitemap.xml` listing those 8 routes on `https://zighresume.com`. Add `Sitemap: https://zighresume.com/sitemap.xml` to `public/robots.txt`.
4. `README.md` lines 3, 4 and 61: change to `https://zighresume.com` and `https://zighresume.com/resume.pdf`.

- **A-01** Given the hub preview build, when Vera requests `/`, `/about`, `/experience`, `/education`, `/skills`, `/certifications`, `/labs`, `/contact`, `/sitemap.xml` and a nonexistent path, then no response body or header contains `grok.me`.
- **A-02** Given each indexable hub route, then the served HTML has exactly one `<link rel="canonical">`, equal to that route's own `https://zighresume.com/<route>`, and that URL returns 200.
- **A-03** Given a nonexistent hub path, then the response is 404, has `noindex`, and has no canonical pointing at the home page.
- **A-04** Given `/sitemap.xml`, then it returns 200 as XML, lists exactly the 8 live hub routes on `https://zighresume.com`, and each returns 200. `/robots.txt` contains `Sitemap: https://zighresume.com/sitemap.xml`.
- **A-05** Given `README.md`, then it contains no `grok.me`, and its live-site links return 200.

### 4.2 Headlatch: `TreeNuts24/headlatch`
Changes:
1. `public/robots.txt` and `public/sitemap.xml`: change `headlatch.grok.me` to `headlatch.zighresume.com`.
2. `e2e/headlatch.spec.ts` lines 375 and 380–383: update the expectations to match.
3. Add a self-canonical per route: `/`, `/rubric`, `/compare`, `/builder`, `/history`.
4. Add `public/og.jpg` from `/workspace/bots/webdev-team/assets/og/headlatch.jpg`.

- **A-06** Given `/robots.txt` and `/sitemap.xml` on the Headlatch preview, then both return 200 and contain only `https://headlatch.zighresume.com` URLs, and each sitemap URL returns 200.
- **A-07** Given `npm run test:e2e` (or the repo's e2e script), then it passes with the `headlatch.zighresume.com` expectations.
- **A-08** Given each Headlatch route above, then the served HTML has exactly one canonical equal to that route's own `https://headlatch.zighresume.com/<route>`.

### 4.3 Sirenlog: `TreeNuts24/sirenlog`
Changes:
1. Add `public/og.jpg` from `/workspace/bots/webdev-team/assets/og/sirenlog.jpg`.
2. The 404 route (`src/routes/$.tsx`): keep `noindex`, and make sure it declares no canonical to `/404`.
3. **Drop `server/middleware/00-strip-grok-extensions.ts`** from the Stage A commit (it was added in `30fd240`). It strips the grok.com script after injection instead of removing it at the source, and it's a Sirenlog-only workaround. Stage B removes the injection at its source in every repo. Don't add the extensions-script removal to Stage A unless Vera asks for it earlier.

- **A-09** Given a nonexistent Sirenlog path, then it returns 404 with `noindex` and no canonical to `https://sirenlog.zighresume.com/404`.
- **A-10** Given Sirenlog's existing per-route canonicals, robots.txt and sitemap, then they're unchanged and still list only `sirenlog.zighresume.com`.

### 4.4 Pentledger: `TreeNuts24/pentledger`
Changes:
1. Add `public/og.jpg` from `/workspace/bots/webdev-team/assets/og/pentledger.jpg`.
2. **Check the local commit that removes the root canonical** in `src/routes/__root.tsx` (`5c6801d`, "Remove duplicate root canonical"). On `main`, the root declared `https://pentledger.zighresume.com/`, and `index.tsx` also declares it, so the change looks like a correct duplicate fix. Confirm that each indexable route declares its own self-canonical: `/`, `/findings`, `/calculator`, `/tracker`, `/methodology`, `/about`. A source check on `5c6801d` finds one per route. Check the served HTML too, especially the 404 page, which must not inherit a canonical to `/`.

- **A-11** Given each Pentledger route, then the served HTML has exactly one canonical, equal to that route's own URL on `https://pentledger.zighresume.com`.
- **A-12** Given Pentledger's robots.txt and sitemap, then they're unchanged and list only `pentledger.zighresume.com`.

### 4.5 Kanquill: `TreeNuts24/kanquill`
Changes:
1. Add `public/og.jpg` from `/workspace/bots/webdev-team/assets/og/kanquill.jpg`.
2. Add a self-canonical `https://kanquill.zighresume.com/` in the served HTML. Kanquill's HTML is a near-empty shell before JavaScript runs, so the tag must be server-rendered.
3. Add `public/robots.txt` with `Sitemap: https://kanquill.zighresume.com/sitemap.xml`, and `public/sitemap.xml` listing `https://kanquill.zighresume.com/`.
4. The README "Source:" GitHub line removal is fine to keep.

- **A-13** Given the Kanquill preview home page, then the HTML returned by curl, before JavaScript, contains exactly one canonical `https://kanquill.zighresume.com/`.
- **A-14** Given `/robots.txt` and `/sitemap.xml` on Kanquill, then both return 200 with the correct content types, and the sitemap lists only `https://kanquill.zighresume.com/`.

### 4.6 Gloss Row: `TreeNuts24/glossrow`
Changes:
1. Add self-canonicals `https://glossrow.zighresume.com/` and `https://glossrow.zighresume.com/book`.
2. Add `public/robots.txt` with a Sitemap line, and `public/sitemap.xml` listing `/` and `/book`. `/book` currently returns 307 to `/book?vehicle=coupe&pkg=full&cadence=biweekly`. Dex checks whether `/book` or the redirected URL is the right sitemap entry, and lists only a URL that returns 200, or records the 307 behavior for Vera.
3. `README.md:7`: change the live demo to `https://glossrow.zighresume.com`.
4. **Remove the footer link** to `https://github.com/TreeNuts24/glossrow` in `src/components/site-footer.tsx`. It breaks the project-site rule against Source or GitHub footer links.

- **A-15** Given `/` and `/book` on the Gloss Row preview, then each has exactly one canonical to its own `https://glossrow.zighresume.com` URL.
- **A-16** Given `/robots.txt` and `/sitemap.xml` on Gloss Row, then both return 200, list only `glossrow.zighresume.com` URLs, and every listed URL is reachable.
- **A-17** Given any Gloss Row page, then the footer contains no link to github.com, and the guardrail scan finds no Source or GitHub footer link on any project site.
- **A-18** Given the Gloss Row README, then the live demo link is `https://glossrow.zighresume.com` and returns 200.

### 4.7 Share images (Sirenlog, Pentledger, Headlatch, Kanquill)
Changes:
- Copy the card to `public/og.jpg` in each repo.
- The Grok PWA template serves `public/og.jpg` as the share image when the file exists (`scripts/grok-pwa-shared.mjs`: `ogCardPublicPath`, `snapshotOgIdentity`).
- Make sure `og:image` and `twitter:image` (add `twitter:image` if missing) are the absolute URL `https://<app>.zighresume.com/og.jpg`, on every route including 404s.
- Add `og:image:alt` describing the card, for example "Sirenlog overview screen showing top alerts by risk".
- Keep `og:image:width` 1200 and `og:image:height` 630.

- **A-19** Given every route of the four apps, including 404s, on the preview, then `og:image` and `twitter:image` equal `https://<app>.zighresume.com/og.jpg`, and no tag contains `og.grok.me`.
- **A-20** Given `https://<app>.zighresume.com/og.jpg` on the preview, then it returns 200 as `image/jpeg`, is 1200×630, is byte-identical to Juno's file, and is under 300 KB.
- **A-21** Given the built output of each of the four apps, then `og.jpg` is present in the static output, and the deployed function serves it.

## 5. Design tokens and assets
- The cards use IBM Plex Sans, a #f7f5f0 background, #1b1b1b titles, #4a4740 descriptors, and each app's own accent. Don't edit, recompress or regenerate them. If a card needs a change, ask Juno.
- Asset paths are listed in the index file.

## 6. Routes and information architecture
No routes change. The URL structure stays as decided in D2: `https://zighresume.com` for the hub and `https://<app>.zighresume.com` for each app.

## 7. Edge cases
- **Unknown paths (404):** correct status, `noindex`, no misleading canonical, and the self-hosted share image.
- **Redirect routes:** hub `/projects` returns 307 to `/#projects`, hub `/links` returns 307 to `/contact`, and Gloss Row `/book` returns 307 to its default query. Canonicals and sitemaps must not point at redirecting URLs unless that's intended and recorded.
- **Preview and `*.vercel.app` hosts:** these emit no `og:image` today because the template treats `vercel.app` hosts specially. Check the OG tags on a host that behaves like production, or record the difference, so Vera doesn't pass a preview that differs from production.
- **Trailing slashes and query strings:** canonicals stay stable, with no duplicates.
- **Build from source:** no `.vercel/output` in git.

## 8. Guardrails (project sites, verbatim from manual 1.8.6)
- **Author:** "Built by Zigh Ghaykub."
- **Contact:** only **zighsecdev@gmail.com**. The resume link is **https://zighresume.com**.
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

## 9. Quality and QA requirements (manual 1.7 and 1.8, relevant parts)
- The type check, lint, format check and production build pass with zero errors and zero new warnings.
- Existing unit and e2e tests pass. Update tests only where the expected URLs legitimately change.
- No high or critical advisories. The lockfile is committed.
- Lighthouse on each changed home page (mobile): SEO 100, Accessibility 100, Best Practices 100, Performance ≥ 90 *(team bars)*.
- axe-core finds 0 violations in light and dark mode. Playwright at 375, 768 and 1280 px, plus 320 px reflow, with zero console or network errors.
- Zero broken links.
- Canonical, robots, sitemap and Open Graph are present and correct (1.8.3): self-referencing canonicals, self-hosted 1200×630 images showing real UI, never `og.grok.me`.
- The security-header baseline (1.8.4) is a separate backlog item. Don't regress any header that exists.

## 10. Technical constraints
- Stack stays as is: TanStack Start on Vite, deployed on Vercel. Don't upgrade dependencies in these PRs.
- Hosting stays on Zigh's own Vercel and Cloudflare accounts.
- The six Vercel projects aren't connected to the GitHub repos yet (**as reported by the team; Dex confirms**). So:
  - A pushed branch may not create a preview deploy.
  - Before anything goes live, Dex writes a **deploy plan** for Zigh's approval. It covers how each repo reaches production (connect the repo to its Vercel project, or another route Zigh chooses), the order, how to verify, and how to roll back (revert, or Vercel Instant Rollback).
  - Connecting a repo to Vercel touches Zigh's accounts, so it needs his OK.
- Local production builds and `vite preview` are fine for checks before any deploy.

## 11. Do not
- Do not commit `.vercel/output`, `.env*` or any secret.
- Do not deploy to production, merge to `main` or `resume-v3`, publish, or change Vercel, Cloudflare, DNS or GitHub settings without Zigh's explicit approval.
- Do not add GitHub or Source footer links. Remove the Gloss Row one.
- Do not touch `zighresumev2` (D6) or the GitHub homepage fields (D7). Both are pending for Zigh.
- Do not try to redirect the old `*.grok.me` hosts. That's outside our repos and pending until the new sites are verified.
- Do not replace the Gloss Row or hub share images (D5, backlog).
- Do not move apps to paths (D2 keeps subdomains).
- Do not use AI-generated images or stock art.
- Do not edit Juno's card files.
- Do not rewrite historical `attachments/*prompt*.txt`.

## 12. PR order
1. **Hub** (`zighresume`, on `resume-v3`): canonicals, sitemap, README.
2. **Headlatch:** robots, sitemap, e2e, canonicals, share image.
3. **Sirenlog:** share image, 404 canonical.
4. **Pentledger:** share image, canonical check.
5. **Kanquill:** share image, canonical, robots, sitemap.
6. **Gloss Row:** canonicals, robots, sitemap, README, footer link removal.

Each PR gets Vera's preview QA before the next one is merged. Stage B starts after Stage A is merged, or is stacked on Stage A branches if Zigh prefers.

## 13. Required final summary from Dex (real outputs only)
For each repo, paste:
- Branch name, base branch and commit SHA.
- `tsc`, lint, format check, unit tests, e2e and build results, with exit codes.
- `npm audit` summary.
- For each route: status, canonical, `og:image`, `twitter:image`.
- robots.txt and sitemap contents.
- `/og.jpg` status, content type, dimensions and byte size.
- Lighthouse mobile scores and axe counts (light and dark).
- Guardrail scan result, and `git ls-files | grep .vercel/output` showing nothing.
- Anything not done, and why.
- The deploy plan for Zigh, or a note that it's still to come.

## 14. Stage A done when
A-01 to A-21 pass on previews or local production builds, Vera signs GO, the deploy plan is approved by Zigh, and Zigh approves each production deploy.

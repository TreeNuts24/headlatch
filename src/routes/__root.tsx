import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { Shell } from "@/components/shell";
import { THEME_BOOT } from "@/lib/theme-boot";
import appCss from "../styles.css?url";

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Headlatch — HTTP security header inspector" },
      {
        name: "description",
        content:
          "Scan a URL or paste response headers. Headlatch grades HTTP security headers, explains every check, and drafts fixes for Nginx, Apache, Vercel, Cloudflare Workers, Next.js, and Express.",
      },
      { name: "robots", content: "index, follow" },
      { name: "theme-color", content: "#0f5f5c" },
      { name: "color-scheme", content: "light dark" },
      { name: "twitter:card", content: "summary_large_image" },
      { property: "og:title", content: "Headlatch" },
      { property: "og:type", content: "website" },
      { property: "og:image", content: "https://headlatch.zighresume.com/og.jpg" },
      { property: "og:image:width", content: "1200" },
      { property: "og:image:height", content: "630" },
      { name: "twitter:image", content: "https://headlatch.zighresume.com/og.jpg" },
      {
        property: "og:image:alt",
        content: "Headlatch home screen with the HTTP security header scan form",
      },
      { name: "apple-mobile-web-app-title", content: "Headlatch" },
      { name: "apple-mobile-web-app-status-bar-style", content: "black" },
    ],
    links: [
      { rel: "icon", href: "/favicon.ico", sizes: "32x32" },
      { rel: "icon", type: "image/svg+xml", href: "/favicon.svg" },
      { rel: "stylesheet", href: appCss },
      { rel: "manifest", href: "/manifest.webmanifest" },
      { rel: "apple-touch-icon", href: "/apple-touch-icon.png" },
    ],
  }),
  component: RootComponent,
  notFoundComponent: () => (
    <div className="py-6">
      <h1 className="text-xl font-semibold">Page not found</h1>
      <p className="mt-2 text-sm text-muted">That route is not part of Headlatch.</p>
    </div>
  ),
});

function RootComponent() {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_BOOT }} />
        <HeadContent />
      </head>
      <body>
        <Shell>
          <Outlet />
        </Shell>
        <Scripts />
      </body>
    </html>
  );
}

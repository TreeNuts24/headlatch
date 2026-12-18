import { Link, useRouterState } from "@tanstack/react-router";
import { LockKeyhole, Menu, Moon, Sun, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { readHistory } from "@/lib/history";
import { browserStorage } from "@/lib/storage";
import { applyTheme, readTheme } from "@/lib/theme-boot";

const NAV = [
  { to: "/", label: "Scan" },
  { to: "/compare", label: "Compare" },
  { to: "/builder", label: "Builder", aria: "CSP Builder" },
  { to: "/rubric", label: "Rubric" },
  { to: "/history", label: "History" },
] as const;

export function Shell({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [banner, setBanner] = useState<string | null>(null);
  const [hydrated, setHydrated] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const headerRef = useRef<HTMLElement>(null);
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const pathRef = useRef(pathname);

  useEffect(() => {
    setHydrated(true);
    setTheme(readTheme());
    const history = readHistory(browserStorage());
    if (!history.available) {
      setBanner(
        "History stays in this browser, but storage is unavailable here. Scans still work.",
      );
    } else if (history.recovered) {
      setBanner("Your saved history couldn't be read and was reset.");
    }
  }, []);

  function toggleTheme() {
    const next = theme === "dark" ? "light" : "dark";
    applyTheme(next);
    setTheme(next);
  }

  const closeMenu = useCallback((restoreFocus: boolean) => {
    setOpen(false);
    if (restoreFocus) menuButtonRef.current?.focus();
  }, []);

  useEffect(() => {
    if (pathRef.current === pathname) return;
    pathRef.current = pathname;
    setOpen(false);
  }, [pathname]);

  useEffect(() => {
    const media = window.matchMedia("(min-width: 768px)");
    const close = () => {
      if (media.matches) setOpen(false);
    };
    media.addEventListener("change", close);
    return () => media.removeEventListener("change", close);
  }, []);

  useEffect(() => {
    if (!open) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    function onKey(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      closeMenu(true);
    }
    function onPointer(event: PointerEvent) {
      const target = event.target;
      if (!(target instanceof Node) || headerRef.current?.contains(target)) return;
      event.preventDefault();
      closeMenu(true);
    }
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
    };
  }, [open, closeMenu]);

  return (
    <div
      className="flex min-h-screen flex-col bg-bg text-fg"
      data-hydrated={hydrated ? "true" : "false"}
    >
      <a
        className="skip-link"
        href="#content"
        onClick={(event) => {
          event.preventDefault();
          const main = document.getElementById("content");
          if (main instanceof HTMLElement) main.focus();
        }}
      >
        Skip to content
      </a>
      {banner ? (
        <div className="border-b border-border bg-surface px-3 py-2 text-sm" role="status">
          <div className="mx-auto flex max-w-6xl items-center justify-between gap-3">
            <p>{banner}</p>
            <button
              type="button"
              className="min-h-11 min-w-11 shrink-0"
              onClick={() => setBanner(null)}
            >
              Dismiss
            </button>
          </div>
        </div>
      ) : null}
      <p className="no-print border-b border-border bg-bg px-3 py-1.5 text-center text-xs text-muted">
        Portfolio project · Educational security header analyzer · Scans run on demand with no
        tracking
      </p>
      <header
        ref={headerRef}
        className={`sticky top-0 z-40 box-border border-b border-border bg-surface ${open ? "shadow-md" : "h-14 md:h-16"}`}
      >
        <div
          className={`mx-auto flex max-w-6xl items-center gap-2 px-3 ${open ? "h-14 md:h-16" : "h-full"}`}
        >
          <Link
            to="/"
            className="inline-flex min-h-11 items-center gap-2 font-semibold whitespace-nowrap"
            aria-label="Headlatch home"
          >
            <LockKeyhole aria-hidden="true" className="size-5" />
            Headlatch
          </Link>
          <nav className="ml-4 hidden items-center gap-1 md:flex" aria-label="Primary">
            {NAV.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                aria-label={"aria" in item ? item.aria : undefined}
                className="inline-flex min-h-11 items-center rounded-md px-2.5 text-sm"
                activeOptions={{ exact: item.to === "/" }}
                activeProps={{
                  className:
                    "inline-flex min-h-11 items-center rounded-md bg-chip px-2.5 text-sm font-semibold",
                }}
              >
                {item.label}
              </Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-1">
            <button
              type="button"
              className="inline-flex size-11 items-center justify-center rounded-md border border-border"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            >
              {theme === "dark" ? (
                <Sun aria-hidden="true" className="size-5" />
              ) : (
                <Moon aria-hidden="true" className="size-5" />
              )}
            </button>
            <button
              ref={menuButtonRef}
              type="button"
              className="inline-flex size-11 items-center justify-center rounded-md border border-border md:hidden"
              aria-expanded={open}
              aria-controls="mobile-nav"
              onClick={() => setOpen((value) => !value)}
            >
              {open ? (
                <X aria-hidden="true" className="size-5" />
              ) : (
                <Menu aria-hidden="true" className="size-5" />
              )}
              <span className="sr-only">{open ? "Close menu" : "Open menu"}</span>
            </button>
          </div>
        </div>
        <nav
          id="mobile-nav"
          hidden={!open}
          className="border-t border-border bg-surface px-3 py-2 md:hidden"
          aria-label="Primary mobile"
        >
          {NAV.map((item) => (
            <Link
              key={item.to}
              to={item.to}
              aria-label={"aria" in item ? item.aria : undefined}
              className="flex min-h-11 items-center rounded-md px-2"
              onClick={() => closeMenu(true)}
            >
              {item.label}
            </Link>
          ))}
        </nav>
      </header>
      <main
        id="content"
        tabIndex={-1}
        className="mx-auto w-full min-w-0 max-w-6xl flex-1 scroll-mt-16 px-3 py-3 outline-none md:px-4"
      >
        {children}
      </main>
      <footer className="no-print border-t border-border px-3 py-4 text-sm">
        <div className="mx-auto flex max-w-6xl flex-col gap-1 sm:flex-row sm:items-center sm:gap-4">
          <p>Built by Zigh Ghaykub</p>
          <a
            className="inline-flex min-h-11 items-center text-link"
            href="https://zighresume.com"
            target="_blank"
            rel="noopener noreferrer"
          >
            Resume
          </a>
          <a
            className="inline-flex min-h-11 items-center text-link"
            href="mailto:zighsecdev@gmail.com"
          >
            Contact
          </a>
        </div>
      </footer>
    </div>
  );
}

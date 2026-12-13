import type { Hop, RawHeader, TlsInfo } from "@/lib/hl-types";

export type HeaderIndex = {
  getAll: (name: string) => string[];
  get: (name: string) => string | undefined;
  has: (name: string) => boolean;
};

export function headerIndex(headers: RawHeader[]): HeaderIndex {
  const map = new Map<string, string[]>();
  for (const header of headers) {
    const key = header.name.toLowerCase();
    const list = map.get(key);
    if (list) list.push(header.value);
    else map.set(key, [header.value]);
  }
  return {
    getAll(name: string): string[] {
      return map.get(name.toLowerCase()) ?? [];
    },
    get(name: string): string | undefined {
      const all = map.get(name.toLowerCase());
      if (!all || all.length === 0) return undefined;
      if (name.toLowerCase() === "set-cookie") return all[0];
      return all.join(", ");
    },
    has(name: string): boolean {
      return (map.get(name.toLowerCase())?.length ?? 0) > 0;
    },
  };
}

export type ParseResult = {
  hops: Hop[];
  error?: string;
};

const STATUS_RE = /^(HTTP\/\d(?:\.\d)?)\s+(\d{3})(?:\s+(.*))?$/i;
const HEADER_RE = /^([^:\s]+)\s*:\s*(.*)$/;
const URL_HINT_RE = /^#\s*url:\s*(\S+)/i;

function emptyTls(): TlsInfo | null {
  return null;
}

function resolveNext(base: string, location: string | null): string {
  if (!location) return base;
  try {
    return new URL(location, base).toString();
  } catch {
    return base;
  }
}

function isSecure(url: string): boolean {
  return url.toLowerCase().startsWith("https:");
}

export function parseRawHeaderDump(input: string): ParseResult {
  if (!input || !input.trim()) {
    return {
      hops: [],
      error: "Couldn't find any headers. Paste a response, or try: curl -sIL https://example.com",
    };
  }
  const text = input
    .replace(/^\uFEFF/, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
  const lines = text.split("\n");
  type Acc = {
    url: string;
    status: number;
    statusText: string;
    protocol: string;
    headers: RawHeader[];
  };
  const blocks: Acc[] = [];
  let current: Acc | null = null;
  let lastHeader = -1;
  let pendingUrl: string | null = null;
  let sawHeader = false;

  const startBlock = (protocol: string, status: number, statusText: string): Acc => {
    const previous = blocks[blocks.length - 1];
    let url = "https://example.com/";
    if (pendingUrl) {
      url = pendingUrl;
      pendingUrl = null;
    } else if (previous) {
      const location = headerIndex(previous.headers).get("location") ?? null;
      url = resolveNext(previous.url, location);
    }
    const block: Acc = { url, status, statusText, protocol, headers: [] };
    blocks.push(block);
    lastHeader = -1;
    return block;
  };

  for (const rawLine of lines) {
    let line = rawLine;
    const urlHint = line.trim().match(URL_HINT_RE);
    if (urlHint?.[1]) {
      pendingUrl = urlHint[1];
      continue;
    }
    if (line.startsWith("< ") || line.startsWith("> ")) {
      const prefix = line[0];
      line = line.slice(2);
      if (prefix === ">") continue;
    } else if (line.startsWith("<") && !line.includes(" ")) {
      line = line.slice(1);
    }

    if (line.trim() === "") {
      lastHeader = -1;
      continue;
    }

    if (/^[ \t]/.test(line) && current && lastHeader >= 0) {
      const header = current.headers[lastHeader];
      if (header) header.value = `${header.value} ${line.trim()}`;
      continue;
    }

    const status = line.trim().match(STATUS_RE);
    if (status) {
      const protocol = (status[1] ?? "HTTP/1.1").toUpperCase();
      const code = Number(status[2] ?? "0");
      const textPart = (status[3] ?? "").trim();
      startBlock(protocol, code, textPart);
      current = blocks[blocks.length - 1] ?? null;
      continue;
    }

    const headerMatch = line.match(HEADER_RE);
    if (headerMatch?.[1]) {
      if (!current) current = startBlock("unknown", 0, "");
      current.headers.push({ name: headerMatch[1], value: (headerMatch[2] ?? "").trim() });
      lastHeader = current.headers.length - 1;
      sawHeader = true;
      continue;
    }
  }

  if (!sawHeader) {
    return {
      hops: [],
      error: "Couldn't find any headers. Paste a response, or try: curl -sIL https://example.com",
    };
  }

  const hops: Hop[] = blocks
    .filter((block) => block.headers.length > 0 || block.status > 0)
    .map((block) => {
      const location = headerIndex(block.headers).get("location") ?? null;
      return {
        url: block.url,
        status: block.status,
        statusText: block.statusText,
        location,
        protocol: block.protocol,
        headers: block.headers,
        elapsedMs: 0,
        secure: isSecure(block.url),
        tls: emptyTls(),
      };
    });

  if (hops.length === 0) {
    return {
      hops: [],
      error: "Couldn't find any headers. Paste a response, or try: curl -sIL https://example.com",
    };
  }
  return { hops };
}

export function hostOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/\.+$/, "").toLowerCase();
  } catch {
    return "";
  }
}

export function pathOf(url: string): string {
  try {
    return new URL(url).pathname || "/";
  } catch {
    return "/";
  }
}

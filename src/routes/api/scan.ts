import { createFileRoute } from "@tanstack/react-router";

async function scanPost({ request }: { request: Request }) {
  const { handleScanRequest } = await import("@/lib/live-scan");
  return handleScanRequest(request);
}

async function scanDenied() {
  const { methodNotAllowed } = await import("@/lib/live-scan");
  return methodNotAllowed();
}

export const Route = createFileRoute("/api/scan")({
  server: {
    handlers: {
      POST: scanPost,
      GET: scanDenied,
      HEAD: scanDenied,
      PUT: scanDenied,
      PATCH: scanDenied,
      DELETE: scanDenied,
      OPTIONS: scanDenied,
    },
  },
});

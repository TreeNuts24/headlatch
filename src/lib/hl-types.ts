export const RUBRIC_VERSION = "1.0.0";

export type Severity = "critical" | "high" | "medium" | "low" | "info" | "pass";

export type FindingKind = "penalty" | "bonus" | "note";

export type CategoryId =
  "transport" | "csp" | "core" | "isolation" | "cors" | "cookies" | "disclosure";

export type Finding = {
  id: string;
  title: string;
  severity: Severity;
  scoreDelta: number;
  kind: FindingKind;
  evidence: string;
  why: string;
  fix: string;
  reference: string;
  category: CategoryId;
};

export type RawHeader = {
  name: string;
  value: string;
};

export type TlsInfo = {
  protocol: string | null;
  subject: string | null;
  issuer: string | null;
  daysRemaining: number | null;
  bestEffort: true;
};

export type Hop = {
  url: string;
  status: number;
  statusText: string;
  location: string | null;
  protocol: string;
  headers: RawHeader[];
  elapsedMs: number;
  secure: boolean;
  tls: TlsInfo | null;
};

export type CookieChip = {
  label: string;
  ok: boolean;
  detail: string;
};

export type ParsedCookie = {
  name: string;
  value: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: "Strict" | "Lax" | "None" | null;
  domain: string | null;
  path: string | null;
  maxAge: number | null;
  expires: string | null;
  raw: string;
  prefix: "host" | "secure" | null;
  sessionish: boolean;
  secureTransport: boolean;
  chips: CookieChip[];
};

export type CspSourceBadge = "ok" | "bad" | "warn" | "neutral";

export type CspDirectiveView = {
  name: string;
  sources: { value: string; badge: CspSourceBadge }[];
  note: string;
};

export type CspView = {
  enforced: string[];
  reportOnly: string[];
  directives: CspDirectiveView[];
  duplicateDirectives: string[];
  unknownDirectives: string[];
};

export type CategoryScore = {
  id: CategoryId;
  label: string;
  score: number;
};

export type TopFix = {
  id: string;
  title: string;
  projectedScore: number;
  projectedGrade: string;
  delta: number;
};

export type AnalysisMode = "live" | "paste" | "sample";

export type Analysis = {
  rubricVersion: string;
  mode: AnalysisMode;
  label: string;
  finalUrl: string;
  hops: Hop[];
  findings: Finding[];
  score: number;
  penaltyScore: number;
  grade: string;
  bonusesApplied: boolean;
  categories: CategoryScore[];
  topFixes: TopFix[];
  cookies: ParsedCookie[];
  csp: CspView | null;
  partial: boolean;
  limitations: string;
};

export type FriendlyError = {
  code: string;
  message: string;
  suggestion: string;
};

export const LIMITATIONS =
  "A scan shows what our server saw for one URL on one request. CDNs and WAFs may vary headers by user agent, path, or region. This is not a penetration test.";

export const CATEGORY_LABELS: Record<CategoryId, string> = {
  transport: "Transport",
  csp: "CSP",
  core: "Core headers",
  isolation: "Isolation",
  cors: "CORS",
  cookies: "Cookies",
  disclosure: "Disclosure",
};

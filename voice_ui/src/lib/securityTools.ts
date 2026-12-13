import { spawn, execFileSync } from "child_process";
import fs from "fs";
import os from "os";
import path from "path";

/**
 * Security tools bridge: lets the LLM invoke SecurityPlatform skill scripts
 * as function calls, with a deterministic scope guard so the model can only
 * test domains the user explicitly authorized (plus related subdomains under
 * the same registrable domain discovered in tool output).
 */

const SKILLS_DIR = process.env.SECURITY_SKILLS_DIR
  ? path.resolve(process.env.SECURITY_SKILLS_DIR)
  : path.resolve(process.cwd(), "../Skills");
function resolvePythonBin(): string {
  if (process.env.PYTHON_BIN) return process.env.PYTHON_BIN;
  // The Skills engine requires Python >= 3.10 (dataclass(slots=True) etc).
  // Bare "python3" resolves against this server's PATH, which on macOS often
  // yields the system Python 3.9 — probe candidates and pick a capable one.
  const candidates = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "python3"];
  for (const candidate of candidates) {
    try {
      execFileSync(candidate, ["-c", "import sys; assert sys.version_info >= (3, 10)"], {
        stdio: "ignore",
      });
      return candidate;
    } catch {
      // candidate missing or too old — try the next one
    }
  }
  return "python3";
}
const PYTHON_BIN = resolvePythonBin();
const OUTPUT_TAIL_CHARS = 6000;

// Second-level public suffixes where the registrable domain has 3 labels.
const SECOND_LEVEL_TLDS = new Set([
  "co.id", "or.id", "ac.id", "go.id", "sch.id", "web.id", "my.id", "biz.id", "mil.id", "desa.id",
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
  "com.au", "net.au", "org.au", "edu.au",
  "com.sg", "net.sg", "org.sg",
  "co.jp", "or.jp", "ne.jp", "ac.jp",
  "co.kr", "or.kr", "ne.kr",
  "com.my", "net.my", "org.my",
  "com.br", "net.br", "org.br",
  "com.mx", "com.nz", "co.nz", "org.nz",
  "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
  "com.cn", "net.cn", "org.cn", "com.tw", "com.hk", "org.hk",
  "co.th", "in.th", "or.th", "co.za", "org.za",
  "com.ph", "net.ph", "org.ph", "com.vn", "net.vn", "com.pk",
]);

const HOST_RE = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})\b/gi;

export function registrableDomain(host: string): string {
  const labels = host.toLowerCase().split(".");
  if (labels.length <= 2) return host.toLowerCase();
  const lastTwo = labels.slice(-2).join(".");
  if (SECOND_LEVEL_TLDS.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

export interface ScopeCheck {
  ok: boolean;
  host: string;
  root: string;
  reason: string;
}

/**
 * Deterministic scope guard. Scope = hosts the user explicitly named, plus
 * hosts under the same registrable domain that appeared in earlier tool
 * output (evidence of a relationship, e.g. sub.site.com linking to
 * api.site.com). Anything else is refused — the model cannot expand scope
 * on its own.
 */
export class ScopeGuard {
  private explicit = new Set<string>();
  private discovered = new Set<string>();
  private roots = new Set<string>();

  static fromUserText(text: string): ScopeGuard {
    const scope = new ScopeGuard();
    for (const match of text.matchAll(HOST_RE)) {
      const host = match[1].toLowerCase();
      scope.explicit.add(host);
      scope.roots.add(registrableDomain(host));
    }
    // Bare IPs and localhost are always explicit if the user named them.
    for (const match of text.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3}|localhost)\b/g)) {
      scope.explicit.add(match[1].toLowerCase());
    }
    return scope;
  }

  private normalize(target: string): string {
    let t = target.trim().toLowerCase();
    t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    t = t.split("/")[0].split("?")[0].split("#")[0];
    t = t.split("@").pop() ?? t;
    return t.split(":")[0];
  }

  check(target: string): ScopeCheck {
    const host = this.normalize(target);
    const root = registrableDomain(host);
    if (this.explicit.has(host)) {
      return { ok: true, host, root, reason: "explicitly authorized by user" };
    }
    if (host === root && this.roots.has(root)) {
      return { ok: true, host, root, reason: "apex of authorized domain" };
    }
    if (this.discovered.has(host) && this.roots.has(root)) {
      return { ok: true, host, root, reason: "related subdomain discovered in-scope" };
    }
    if (this.roots.size === 0) {
      return { ok: false, host, root, reason: "no domain authorized — user must name a target domain" };
    }
    return {
      ok: false,
      host,
      root,
      reason:
        `host '${host}' is outside the authorized scope ` +
        `(authorized: ${[...this.explicit].join(", ")}` +
        `${this.discovered.size ? `; related: ${[...this.discovered].join(", ")}` : ""}). ` +
        `Ask the user to authorize this domain explicitly.`,
    };
  }

  /** Extract newly-discovered in-scope hosts from tool output. */
  absorbOutput(text: string): string[] {
    const found = new Set<string>();
    for (const match of text.matchAll(HOST_RE)) {
      const host = match[1].toLowerCase();
      if (
        !this.explicit.has(host) &&
        !this.discovered.has(host) &&
        this.roots.has(registrableDomain(host))
      ) {
        this.discovered.add(host);
        found.add(host);
      }
    }
    return [...found];
  }

  describeScope(): string {
    const parts = [...this.explicit];
    if (this.discovered.size) parts.push(`+ related: ${[...this.discovered].join(", ")}`);
    return parts.join(", ") || "(none)";
  }
}

interface ToolResult {
  text: string;
  raw: string;
}

interface ToolSpec {
  timeoutMs: number;
  build(args: Record<string, string>): { script: string; argv: string[]; out?: string }[] | { error: string };
  summarize(outputs: { stdout: string; json: unknown | null }[]): string;
}

function tmpOut(name: string): string {
  return path.join(os.tmpdir(), `voice_ui_${name}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}.json`);
}

function summarizeJson(json: unknown): string {
  if (json == null) return "";
  try {
    const s = JSON.stringify(json, null, 1);
    return s.length > OUTPUT_TAIL_CHARS ? s.slice(0, OUTPUT_TAIL_CHARS) + "\n…(truncated)" : s;
  } catch {
    return "";
  }
}

function tail(text: string): string {
  const t = text.trim();
  return t.length > OUTPUT_TAIL_CHARS ? "…(truncated)\n" + t.slice(-OUTPUT_TAIL_CHARS) : t;
}

const TOOLS: Record<string, ToolSpec> = {
  find_subdomains: {
    timeoutMs: 300_000,
    build: (a) => {
      if (!a.domain) return { error: "parameter 'domain' (root domain, mis. site.com) wajib diisi" };
      return [
        {
          script: "subdomain_finder/find_subdomains.py",
          argv: ["--domain", a.domain, "--workers", "20", "--max-pages", "15"],
        },
      ];
    },
    summarize: (outs) => tail(outs[0].stdout),
  },
  idor_scan: {
    timeoutMs: 300_000,
    build: (a) => {
      if (!a.target) return { error: "parameter 'target' (base URL) wajib diisi" };
      if (!a.user_a || !a.user_b) {
        return {
          error:
            "idor_scan memerlukan dua akun uji: 'user_a' (korban) dan 'user_b' (penyerang), format user:pass. Minta kredensial kepada pengguna.",
        };
      }
      const out = tmpOut("idor");
      return [
        {
          script: "broken_access_control/idor/coordinator.py",
          argv: ["--target", a.target, "--user-a", a.user_a, "--user-b", a.user_b, "--out", out],
          out,
        },
      ];
    },
    summarize: (outs) => {
      const j = summarizeJson(outs[0].json);
      return j || tail(outs[0].stdout);
    },
  },
  xss_scan: {
    timeoutMs: 240_000,
    build: (a) => {
      if (!a.url) return { error: "parameter 'url' wajib diisi" };
      const out = tmpOut("xss");
      const llmUrl = process.env.LLM_BASE_URL || "http://localhost:11434/v1";
      const llmModel = process.env.LLM_MODEL || "qwen3:8b";
      return [
        {
          script: "xss/xss_coordinator.py",
          argv: ["--url", a.url, "--llm-url", llmUrl, "--llm-model", llmModel, "--out", out],
          out,
        },
      ];
    },
    summarize: (outs) => summarizeJson(outs[0].json) || tail(outs[0].stdout),
  },
  csrf_scan: {
    timeoutMs: 240_000,
    build: (a) => {
      if (!a.url) return { error: "parameter 'url' wajib diisi" };
      const formsOut = tmpOut("csrf_forms");
      const checkOut = tmpOut("csrf_check");
      const cookie = a.cookie ? ["--cookie", a.cookie] : [];
      return [
        { script: "csrf/enumerate_forms.py", argv: ["--url", a.url, ...cookie, "--out", formsOut], out: formsOut },
        { script: "csrf/check_csrf.py", argv: ["--file", formsOut, ...cookie, "--out", checkOut], out: checkOut },
      ];
    },
    summarize: (outs) => {
      const check = summarizeJson(outs[1]?.json);
      return check || tail(outs.map((o) => o.stdout).join("\n"));
    },
  },
  infoleak_scan: {
    timeoutMs: 240_000,
    build: (a) => {
      if (!a.url) return { error: "parameter 'url' wajib diisi" };
      const probeOut = tmpOut("infoleak_probe");
      const leakOut = tmpOut("infoleak_findings");
      return [
        { script: "info_disclosure/probe_paths.py", argv: ["--url", a.url, "--out", probeOut], out: probeOut },
        { script: "info_disclosure/check_leak.py", argv: ["--file", probeOut, "--out", leakOut], out: leakOut },
      ];
    },
    summarize: (outs) => {
      const findings = summarizeJson(outs[1]?.json);
      return findings || tail(outs.map((o) => o.stdout).join("\n"));
    },
  },
  dir_listing: {
    timeoutMs: 240_000,
    build: (a) => {
      if (!a.url) return { error: "parameter 'url' wajib diisi" };
      const out = tmpOut("dirlist");
      return [{ script: "directory_listing/directory_listing.py", argv: ["--url", a.url, "--out", out], out }];
    },
    summarize: (outs) => summarizeJson(outs[0].json) || tail(outs[0].stdout),
  },
};

const TARGET_PARAM: Record<string, string> = {
  find_subdomains: "domain",
  idor_scan: "target",
  xss_scan: "url",
  csrf_scan: "url",
  infoleak_scan: "url",
  dir_listing: "url",
};

export const SECURITY_TOOL_DEFS = [
  {
    type: "function",
    function: {
      name: "find_subdomains",
      description:
        "Enumerasi subdomain dari sebuah root domain (DNS bruteforce, scrape, zone-transfer attempt). Gunakan untuk memetakan permukaan serangan atau menemukan subdomain yang berhubungan dengan target. Domain harus dalam scope yang diizinkan pengguna.",
      parameters: {
        type: "object",
        properties: {
          domain: { type: "string", description: "Root domain, mis. site.com" },
        },
        required: ["domain"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "idor_scan",
      description:
        "Jalankan pipeline deteksi IDOR/BOLA otonom (multi-agent + validator deterministik) terhadap sebuah target. Memerlukan dua akun uji dari pengguna.",
      parameters: {
        type: "object",
        properties: {
          target: { type: "string", description: "Base URL target, mis. https://sub.site.com" },
          user_a: { type: "string", description: "Akun korban format user:pass" },
          user_b: { type: "string", description: "Akun penyerang format user:pass" },
        },
        required: ["target"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "xss_scan",
      description:
        "Jalankan pipeline XSS otonom (probe refleksi deterministik, lalu eskalasi LLM solver bila perlu) pada sebuah URL. " +
        "Tool ini dieksekusi di mesin pengguna — BISA mengakses localhost dan jaringan internal. " +
        "Untuk permintaan 'cari/tes XSS di <url>', SELALU panggil tool ini; jangan menjawab dengan panduan manual.",
      parameters: {
        type: "object",
        properties: { url: { type: "string", description: "URL halaman target" } },
        required: ["url"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "csrf_scan",
      description:
        "Enumerasi form pada halaman lalu periksa perlindungan CSRF-nya (token, SameSite, replay).",
      parameters: {
        type: "object",
        properties: {
          url: { type: "string", description: "URL halaman target" },
          cookie: { type: "string", description: "Opsional, 'name=val; name2=val2' untuk halaman terautentikasi" },
        },
        required: ["url"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "infoleak_scan",
      description:
        "Probe path sensitif (.env, .git, backup, dll) dan verifikasi kebocoran informasi secara deterministik.",
      parameters: {
        type: "object",
        properties: { url: { type: "string", description: "Base URL target" } },
        required: ["url"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "dir_listing",
      description: "Periksa kerentanan directory listing pada sebuah URL.",
      parameters: {
        type: "object",
        properties: { url: { type: "string", description: "URL target" } },
        required: ["url"],
      },
    },
  },
];

export function isSecurityTool(name: string): boolean {
  return name in TOOLS;
}

function runScript(
  script: string,
  argv: string[],
  timeoutMs: number
): Promise<{ stdout: string; code: number | null; timedOut: boolean }> {
  return new Promise((resolve) => {
    const proc = spawn(PYTHON_BIN, [path.join(SKILLS_DIR, script), ...argv], {
      cwd: SKILLS_DIR,
      env: process.env,
    });
    let out = "";
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
    }, timeoutMs);
    proc.stdout.on("data", (d) => (out += d.toString()));
    proc.stderr.on("data", (d) => (out += d.toString()));
    proc.on("error", (err) => {
      clearTimeout(timer);
      resolve({ stdout: `spawn error: ${err.message}`, code: null, timedOut: false });
    });
    proc.on("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ stdout: out, code, timedOut: signal === "SIGKILL" });
    });
  });
}

export async function runSecurityTool(
  name: string,
  argsJson: string,
  scope: ScopeGuard,
  onStatus: (msg: string) => void
): Promise<ToolResult> {
  const spec = TOOLS[name];
  if (!spec) return { text: `Unknown security tool: ${name}`, raw: "" };

  let args: Record<string, string> = {};
  try {
    args = JSON.parse(argsJson || "{}");
  } catch {
    return { text: "Tool arguments are not valid JSON.", raw: "" };
  }

  // Deterministic scope enforcement — the model cannot bypass this.
  const targetParam = TARGET_PARAM[name];
  const target = args[targetParam];
  if (target) {
    const check = scope.check(target);
    if (!check.ok) {
      return {
        text: `SCOPE_VIOLATION: ${check.reason} Tool tidak dijalankan.`,
        raw: check.reason,
      };
    }
    onStatus(`Target ${check.host} dalam scope (${check.reason})`);
  }

  const steps = spec.build(args);
  if (!Array.isArray(steps)) return { text: steps.error, raw: steps.error };

  const outputs: { stdout: string; json: unknown | null }[] = [];
  const rawParts: string[] = [];
  for (const step of steps) {
    onStatus(`Menjalankan ${path.basename(step.script)} …`);
    const { stdout, code, timedOut } = await runScript(step.script, step.argv, spec.timeoutMs);
    rawParts.push(`$ ${step.script} ${step.argv.join(" ")}\n${stdout}`);
    let json: unknown = null;
    if (step.out && fs.existsSync(step.out)) {
      try {
        json = JSON.parse(fs.readFileSync(step.out, "utf-8"));
      } catch {
        json = null;
      }
    }
    outputs.push({ stdout, json });
    if (timedOut) {
      return { text: `${name}: TIMEOUT setelah ${Math.round(spec.timeoutMs / 1000)}s.\n${tail(stdout)}`, raw: rawParts.join("\n") };
    }
    if (code !== 0 && outputs.length === steps.length) {
      // Report but still surface stdout — the model can interpret it.
      return {
        text: `${name}: script exit code ${code}.\n${spec.summarize(outputs)}\n---\n${tail(stdout)}`,
        raw: rawParts.join("\n"),
      };
    }
  }

  const summary = spec.summarize(outputs);
  return { text: `${name} selesai.\n${summary}`, raw: rawParts.join("\n") };
}

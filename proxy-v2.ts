// ChromisOS proxy v2
// v1: original by Henry. v2: follows 20 redirects, routes Web Worker requests (incl. revoked blob workers),
//     passes file lengths through, never rewrites partial (206) responses.
// v3: client cookie jar (document.cookie + fetch/XHR), Request-aware fetch, history/innerHTML/sendBeacon/EventSource hooks,
//     meta-refresh rewriting, and per-host memory of which browser identity worked (fewer retries).
// v4: target URLs in the path (/https/example.com/a?b=1) instead of ?url=, so relative links,
//     module imports, workers and redirects resolve to the right target with no rewriting.
//     ?url= still works, so old setup URLs keep going.
// Every response carries `x-proxy-version`, so you can check which version is deployed.
//
// Supabase Edge Function: generic CORS proxy with HTML/CSS rewriting
// Usage: https://<project-ref>.supabase.co/functions/v1/proxy/https/example.com/a?b=1
// (old form: ?url=<encoded target URL>; or send the target in an `x-target-url` header)
// Add &raw=1 to skip rewriting and get the response untouched.
// Add &json=1 to get mirror redirects as JSON ({ "redirect": "..." }) instead of a redirecting page.
//
// Deploy with --no-verify-jwt, otherwise <img>/<link>/<script> tags (which
// can't send an Authorization/apikey header) get a 401:
//   supabase functions deploy proxy --no-verify-jwt
//
// Optional secrets (supabase secrets set NAME=value):
//   ALLOWED_ORIGINS   comma-separated origins allowed to call the proxy (default "*")
//                     (add "null" if you render pages in a srcdoc/sandboxed iframe)
//   ALLOWED_HOSTS     comma-separated target hostnames allowed (default: any public host)
//   PROXY_KEY         if set, callers must send header `x-proxy-key: <value>`
//   PROXY_PUBLIC_URL  public URL of this function, if auto-detection is wrong
//   MAX_ATTEMPTS      how many browser identities to try when a site returns 403/406/503 (default 4)
//   UPSTREAM_PROXY    optional http(s) proxy URL (e.g. residential) used as a last-resort retry
//   CHROME_VERSION / FIREFOX_VERSION  major versions used in the spoofed User-Agent
//   REDIRECTS         extra mirrors, e.g. "youtube.com=https://your-invidious.example,host2=https://other.example"
//
// YouTube: set  REDIRECTS="youtube.com=https://YOUR-INVIDIOUS-INSTANCE"
//   youtube.com, m./music.youtube.com, youtu.be and youtube-nocookie.com all go to that mirror.
//
// Callers may also send: x-forward-cookie (cookies for the target), x-forward-authorization

// Browser globals used only by runtime(). That function is sent to the page with .toString()
// and runs in the browser, so these names must exist here for the type check only.
declare const Document: any;
declare const Element: any;
declare const XMLHttpRequest: any;
declare const history: any;
type InsertPosition = string;

const PROXY_VERSION = "4";
const ALLOWED_ORIGINS = list(Deno.env.get("ALLOWED_ORIGINS") ?? "*");
const ALLOWED_HOSTS = list(Deno.env.get("ALLOWED_HOSTS") ?? "");
const PROXY_KEY = Deno.env.get("PROXY_KEY") ?? "";
const MAX_REDIRECTS = 20; // browsers allow ~20; login/CDN chains often need more than 5
const TIMEOUT_MS = 25_000;

// Sites that should be opened from their own mirror instead of being proxied.
// Extra entries via secret: REDIRECTS="host=https://mirror.example,host2=https://other.example"
const REDIRECTS: Record<string, string> = {};
for (const pair of (Deno.env.get("REDIRECTS") ?? "").split(",")) {
  const i = pair.indexOf("=");
  if (i > 0) REDIRECTS[pair.slice(0, i).trim().toLowerCase()] = pair.slice(i + 1).trim().replace(/\/+$/, "");
}

// Sites that are fetched THROUGH the proxy from a mirror (the browser never talks to the mirror).
// Extra entries via secret: MIRRORS="host=https://mirror.example"
const MIRRORS: Record<string, string> = {
  "youtube.com": "https://inv.nadeko.net",
  // tboi.online serves the same game as this Worker copy. Proxy the copy, do not bounce the tab:
  // a redirect page cannot run a 50 MB WebAssembly game inside the desktop.
  "tboi.online": "https://tboi.henrymance521.workers.dev",
};
for (const pair of (Deno.env.get("MIRRORS") ?? "").split(",")) {
  const i = pair.indexOf("=");
  if (i > 0) MIRRORS[pair.slice(0, i).trim().toLowerCase()] = pair.slice(i + 1).trim().replace(/\/+$/, "");
}
function redirectFor(t: URL): string | null {
  return mirrorFor(t, REDIRECTS);
}

function mirrorFor(t: URL, map: Record<string, string>): string | null {
  const host = t.hostname.toLowerCase().replace(/^(www|m|music)\./, "");
  const base = map[host] ??
    (host === "youtu.be" || host === "youtube-nocookie.com" ? map["youtube.com"] : undefined);
  if (!base) return null;

  // youtu.be/<id>?t=30  ->  /watch?v=<id>&t=30
  if (host === "youtu.be") {
    const id = t.pathname.slice(1);
    const rest = t.search ? "&" + t.search.slice(1) : "";
    return `${base}/watch?v=${encodeURIComponent(id)}${rest}`;
  }
  return base + t.pathname + t.search + t.hash;
}
const MAX_REWRITE_BYTES = 10 * 1024 * 1024; // don't buffer bigger HTML/CSS than this

function list(s: string) {
  return s.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
}

// <img>, <link>, <script> requests have no Origin header; fall back to Referer.
function callerOrigin(req: Request): string {
  const o = req.headers.get("origin");
  if (o) return o.toLowerCase();
  const r = req.headers.get("referer");
  if (r) {
    try {
      return new URL(r).origin.toLowerCase();
    } catch { /* ignore */ }
  }
  return "";
}

function corsHeaders(req: Request): Headers {
  const origin = req.headers.get("origin") ?? "";
  const allowAll = ALLOWED_ORIGINS.includes("*");
  const ok = allowAll || ALLOWED_ORIGINS.includes(origin.toLowerCase());
  const h = new Headers();
  h.set("Access-Control-Allow-Origin", ok ? (allowAll ? "*" : origin) : "null");
  h.set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS");
  h.set(
    "Access-Control-Allow-Headers",
    req.headers.get("access-control-request-headers") ?? "*",
  );
  h.set("Access-Control-Expose-Headers", "*");
  h.set("Access-Control-Max-Age", "86400");
  h.set("Cross-Origin-Resource-Policy", "cross-origin");
  h.set("Vary", "Origin");
  h.set("x-proxy-version", PROXY_VERSION);
  return h;
}

function originAllowed(req: Request) {
  if (ALLOWED_ORIGINS.includes("*")) return true;
  return ALLOWED_ORIGINS.includes(callerOrigin(req));
}

// ---- SSRF protection ----
function isPrivateIPv4(ip: string) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => isNaN(n))) return false;
  const [a, b] = p;
  return (
    a === 0 || a === 10 || a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

function isPrivateIPv6(ip: string) {
  const s = ip.toLowerCase();
  return (
    s === "::" || s === "::1" ||
    s.startsWith("fc") || s.startsWith("fd") ||
    s.startsWith("fe8") || s.startsWith("fe9") ||
    s.startsWith("fea") || s.startsWith("feb") ||
    s.startsWith("::ffff:")
  );
}

async function assertSafeTarget(u: URL) {
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Only http/https targets are allowed");
  }
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (ALLOWED_HOSTS.length && !ALLOWED_HOSTS.includes(host)) {
    throw new Error("Target host is not in ALLOWED_HOSTS");
  }
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new Error("Blocked host");
  }
  if (isPrivateIPv4(host) || (host.includes(":") && isPrivateIPv6(host))) {
    throw new Error("Blocked private address");
  }
  // Resolve DNS and make sure it doesn't point at a private IP
  if (!/^[\d.]+$/.test(host) && !host.includes(":")) {
    try {
      const v4 = await Deno.resolveDns(host, "A").catch(() => []);
      const v6 = await Deno.resolveDns(host, "AAAA").catch(() => []);
      if (v4.some(isPrivateIPv4) || v6.some(isPrivateIPv6)) {
        throw new Error("Blocked private address");
      }
    } catch (e) {
      if (e instanceof Error && e.message === "Blocked private address") throw e;
      // DNS API unavailable: fall through
    }
  }
}

// ---- URL / HTML / CSS rewriting ----

// Target in the path: /https/host/path?query. The first /https/ or /http/ segment marks the target.
const PATH_TARGET = /\/(https?)\/([^/?#].*)$/i;

function targetFromPath(pathname: string): { raw: string; index: number } | null {
  const m = PATH_TARGET.exec(pathname);
  if (!m) return null;
  return { raw: m[1].toLowerCase() + "://" + m[2], index: m.index };
}

/** The proxy's own URL, without the target part: the base for every rewritten address. */
function proxyBase(reqUrl: URL): string {
  const explicit = Deno.env.get("PROXY_PUBLIC_URL");
  if (explicit) return explicit.replace(/\/+$/, "");
  const t = targetFromPath(reqUrl.pathname);
  const path = (t ? reqUrl.pathname.slice(0, t.index) : reqUrl.pathname).replace(/\/+$/, "");
  const sb = Deno.env.get("SUPABASE_URL");
  if (sb) {
    const prefix = path.startsWith("/functions/v1") ? "" : "/functions/v1";
    return sb.replace(/\/+$/, "") + prefix + path;
  }
  return reqUrl.origin + path;
}

const SKIP_URL = /^(data:|blob:|javascript:|mailto:|tel:|about:|#)/i;

function decodeAttr(s: string) {
  return s.replace(/&amp;/gi, "&").replace(/&#38;/g, "&").replace(/&quot;/gi, '"').replace(/&#39;/g, "'");
}

/** Resolve u against base and route it through the proxy. */
function px(u: string, base: URL, proxy: string): string {
  const t = u.trim();
  if (!t || SKIP_URL.test(t) || t.startsWith(proxy)) return u;
  try {
    const abs = new URL(t, base);
    if (abs.protocol !== "http:" && abs.protocol !== "https:") return u;
    return proxy + "/" + abs.protocol.slice(0, -1) + "/" + abs.host + abs.pathname + abs.search + abs.hash;
  } catch {
    return u;
  }
}

/** Resolve u against base but leave it pointing at the real site (for links). */
function absolute(u: string, base: URL): string {
  const t = u.trim();
  if (!t || SKIP_URL.test(t)) return u;
  try {
    return new URL(t, base).toString();
  } catch {
    return u;
  }
}

function rewriteSrcset(v: string, base: URL, proxy: string) {
  return v.split(/,\s+/).map((part) => {
    const m = part.trim().match(/^(\S+)(\s+.*)?$/);
    if (!m) return part;
    return px(m[1], base, proxy) + (m[2] ?? "");
  }).join(", ");
}

function rewriteCss(css: string, base: URL, proxy: string): string {
  css = css.replace(
    /url\(\s*(['"]?)(.*?)\1\s*\)/gi,
    (_m, q: string, u: string) => `url(${q}${px(u, base, proxy)}${q})`,
  );
  css = css.replace(
    /@import\s+(['"])(.*?)\1/gi,
    (_m, q: string, u: string) => `@import ${q}${px(u, base, proxy)}${q}`,
  );
  return css;
}

const URL_ATTRS = new Set([
  "src", "data-src", "data-lazy-src", "data-original", "poster", "data-poster",
  "data-bg", "data-background", "data-background-image",
]);
const SRCSET_ATTRS = new Set(["srcset", "data-srcset", "imagesrcset"]);

// ---- Client runtime (injected after the base shim). Serialized with .toString(): keep it self-contained. ----
// deno-lint-ignore no-explicit-any
function runtime(P: string, B0: string) {
  // deno-lint-ignore no-explicit-any
  const W: any = window, OU = URL, mem: any = {};
  let B = B0;
  const SKIP = /^(data:|blob:|javascript:|mailto:|tel:|about:|#)/i;
  const tgt = (s: string): URL => {
    if (s.indexOf(P) === 0) {
      const m = /^\/(https?)\/(.+)$/i.exec(s.slice(P.length));
      if (m) return new OU(m[1].toLowerCase() + "://" + m[2]);
    }
    return new OU(s);
  };
  // Resolve against the real page URL; returns an absolute string, or null for things we leave alone
  // deno-lint-ignore no-explicit-any
  const abs = (u: any): string | null => {
    try {
      const s = u instanceof OU ? u.href : typeof u === "string" ? u.trim() : u && u.url;
      if (!s || typeof s !== "string" || SKIP.test(s)) return null;
      if (s.indexOf(P) === 0) return s;
      let a = new OU(s, B);
      if (a.origin === location.origin && a.origin !== "null") a = new OU(a.pathname + a.search + a.hash, B);
      return /^https?:$/.test(a.protocol) ? a.href : null;
    } catch {
      return null;
    }
  };
  const px = (a: string) => {
    if (a.indexOf(P) === 0) return a;
    const u = new OU(a);
    return P + "/" + u.protocol.slice(0, -1) + "/" + u.host + u.pathname + u.search + u.hash;
  };

  // Cookie jar per target host (localStorage, in-memory fallback for sandboxed iframes)
  const jar = (h: string): Record<string, string> => {
    try {
      return JSON.parse(localStorage.getItem("__pxc:" + h) || "{}");
    } catch {
      return mem[h] || {};
    }
  };
  const save = (h: string, j: Record<string, string>) => {
    mem[h] = j;
    try {
      localStorage.setItem("__pxc:" + h, JSON.stringify(j));
    } catch { /* sandboxed */ }
  };
  const cookieFor = (h: string) => Object.entries(jar(h)).map(([k, v]) => k + "=" + v).join("; ");
  const absorb = (h: string, hdr: string | null) => {
    if (!hdr) return;
    try {
      const j = jar(h);
      for (const [n, v] of JSON.parse(decodeURIComponent(hdr))) {
        if (v === null) delete j[n];
        else j[n] = v;
      }
      save(h, j);
    } catch { /* ignore */ }
  };
  try {
    Object.defineProperty(Document.prototype, "cookie", {
      configurable: true,
      get() {
        return cookieFor(new OU(B).hostname);
      },
      set(v: string) {
        const nv = String(v).split(";")[0], i = nv.indexOf("=");
        if (i < 1) return;
        const h = new OU(B).hostname, j = jar(h), n = nv.slice(0, i).trim();
        if (/;\s*max-age\s*=\s*(0|-)/i.test(String(v))) delete j[n];
        else j[n] = nv.slice(i + 1).trim();
        save(h, j);
      },
    });
  } catch { /* ignore */ }

  // fetch: handles Request objects, sends the jar, stores Set-Cookie echoes
  const f = W.fetch;
  if (f) {
    // deno-lint-ignore no-explicit-any
    W.fetch = function (this: any, i: any, o?: any) {
      const a = abs(i);
      if (!a) return f.call(this, i, o);
      const h = tgt(a).hostname, c = cookieFor(h);
      const init = Object.assign({}, o);
      const hd = new Headers(init.headers || (i && i.headers) || undefined);
      if (c) hd.set("x-forward-cookie", c);
      init.headers = hd;
      const arg = i instanceof Request ? new Request(px(a), i) : px(a);
      return f.call(this, arg, init).then((r: Response) => {
        absorb(h, r.headers.get("x-set-cookie"));
        return r;
      });
    };
  }
  const xo = XMLHttpRequest.prototype.open, xs = XMLHttpRequest.prototype.send;
  // deno-lint-ignore no-explicit-any
  XMLHttpRequest.prototype.open = function (this: any, m: string, u: any) {
    const a = abs(u);
    this.__h = a ? tgt(a).hostname : "";
    // deno-lint-ignore no-explicit-any
    const args: any = arguments;
    args[1] = a ? px(a) : u;
    return xo.apply(this, args);
  };
  // deno-lint-ignore no-explicit-any
  XMLHttpRequest.prototype.send = function (this: any, b?: any) {
    const h = this.__h;
    if (h) {
      const c = cookieFor(h);
      if (c) try { this.setRequestHeader("x-forward-cookie", c); } catch { /* ignore */ }
      this.addEventListener("loadend", () => absorb(h, this.getResponseHeader("x-set-cookie")));
    }
    return xs.call(this, b);
  };

  // SPA navigation: keep the proxy URL valid, remember the real page URL for later relative URLs
  for (const k of ["pushState", "replaceState"] as const) {
    const o = history[k];
    // deno-lint-ignore no-explicit-any
    history[k] = function (this: any, st: any, t: string, u?: any) {
      if (u != null) {
        try {
          const a = abs(u);
          if (a) {
            B = tgt(a).href;
            return o.call(this, st, t, px(a));
          }
        } catch { /* fall through */ }
      }
      return o.call(this, st, t, u);
    };
  }

  // Beacons and event streams
  const nav: any = navigator; // sendBeacon is not in Deno's Navigator type
  const sb = nav.sendBeacon;
  // deno-lint-ignore no-explicit-any
  if (sb) nav.sendBeacon = function (this: any, u: any, d?: any) {
    const a = abs(u);
    return sb.call(nav, a ? px(a) : u, d);
  };
  const ES = W.EventSource;
  if (ES) {
    W.EventSource = class extends ES {
      // deno-lint-ignore no-explicit-any
      constructor(u: any, o?: any) {
        const a = abs(u);
        super(a ? px(a) : u, o);
      }
    };
  }

  // HTML strings inserted by scripts: proxy src/poster/<link href> before the browser starts loading them
  // deno-lint-ignore no-explicit-any
  const fix = (_m: string, a: string, q: string, v: string) => {
    const x = abs(v.replace(/&amp;/g, "&"));
    return a + q + (x ? px(x) : v) + q;
  };
  const rh = (h: unknown) =>
    typeof h !== "string" ? h : h
      .replace(/(\s(?:src|poster)\s*=\s*)(["'])(.*?)\2/gi, fix)
      .replace(/(<link\b[^>]*?\shref\s*=\s*)(["'])(.*?)\2/gi, fix);
  for (const p of ["innerHTML", "outerHTML"]) {
    const d = Object.getOwnPropertyDescriptor(Element.prototype, p);
    if (d && d.set) {
      const set = d.set;
      Object.defineProperty(Element.prototype, p, {
        configurable: true,
        enumerable: d.enumerable,
        get: d.get,
        set(v) {
          set.call(this, rh(v));
        },
      });
    }
  }
  const iah = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function (pos: InsertPosition, h: string) {
    return iah.call(this, pos, rh(h) as string);
  };
}

function rewriteHtml(html: string, base: URL, proxy: string): string {
  // Content that would break or fight the rewriting
  html = html.replace(/<base\b[^>]*>/gi, "");
  html = html.replace(/<meta\b[^>]*http-equiv\s*=\s*["']?content-security-policy[^>]*>/gi, "");

  // <style> blocks
  html = html.replace(
    /(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi,
    (_m, o: string, css: string, c: string) => o + rewriteCss(css, base, proxy) + c,
  );

  // Hide inline <script> bodies so the tag regex can't mangle JS like `a<b && c>d`
  const scripts: string[] = [];
  html = html.replace(
    /(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi,
    (_m, o: string, body: string, c: string) => {
      scripts.push(body);
      return o + "\u0000S" + (scripts.length - 1) + "\u0000" + c;
    },
  );

  // Tags
  html = html.replace(/<([a-z][a-z0-9-]*)(\s[^>]*)?>/gi, (m, tag: string, attrs?: string) => {
    if (!attrs) return m;
    const t = tag.toLowerCase();
    const newAttrs = attrs.replace(
      /([^\s=\/"'<>]+)(\s*=\s*)(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g,
      (_am, name: string, eq: string, d?: string, s?: string, u?: string) => {
        const n = name.toLowerCase();
        const raw = d ?? s ?? u ?? "";
        const val = decodeAttr(raw);
        const q = s !== undefined ? "'" : '"';
        const wrap = (v: string) => `${name}${eq}${q}${v}${q}`;

        if (n === "integrity") return ""; // hash would no longer match rewritten files
        if (n === "style") return wrap(rewriteCss(val, base, proxy).replace(/"/g, "&quot;"));
        if (SRCSET_ATTRS.has(n)) return wrap(rewriteSrcset(val, base, proxy));
        if (URL_ATTRS.has(n)) {
          if (t === "iframe" || t === "frame") return wrap(absolute(val, base));
          return wrap(px(val, base, proxy));
        }
        if (n === "href") {
          if (t === "link") return wrap(px(val, base, proxy)); // css, icons, preloads
          return wrap(absolute(val, base)); // <a>, <area>: keep pointing at the real site
        }
        if (n === "action") return wrap(absolute(val, base));
        if (n === "content" && t === "meta" && /^\s*\d+\s*;\s*url\s*=/i.test(val)) {
          return wrap(val.replace(/(url\s*=\s*)(['"]?)([^'"]+)\2/i, (_x, a: string, q: string, u: string) => a + q + absolute(u, base) + q));
        }
        return _am;
      },
    );
    return `<${tag}${newAttrs}>`;
  });

  html = html.replace(/\u0000S(\d+)\u0000/g, (_m, i: string) => scripts[Number(i)]);

  // Runtime shim for things set by JS (lazy loaders, fetch(), XHR, new Image())
  const shim = `<script>(function(){var OU=window.URL,P=${JSON.stringify(proxy)},B=${JSON.stringify(base.toString())};
function fixBase(b){try{if(b instanceof OU)b=b.href;if(typeof b==="string"&&/^(about|blob|data):/i.test(b))return B}catch(e){}return b}
function U(u,b){return arguments.length>1&&b!==undefined?new OU(u,fixBase(b)):new OU(u)}
U.prototype=OU.prototype;Object.setPrototypeOf(U,OU);window.URL=U;
function px(u){try{if(u instanceof OU)u=u.href;if(typeof u!=="string")return u;var t=u.trim();
if(!t||/^(data:|blob:|javascript:|mailto:|tel:|about:|#)/i.test(t)||t.indexOf(P)===0)return u;
var a=new OU(t,B);
if(a.origin===location.origin&&a.origin!=="null")a=new OU(a.pathname+a.search+a.hash,B);
if(a.protocol!=="http:"&&a.protocol!=="https:")return u;
return P+"/"+a.protocol.slice(0,-1)+"/"+a.host+a.pathname+a.search+a.hash}catch(e){return u}}
var of=window.fetch;if(of)window.fetch=function(i,o){if(typeof i==="string"||i instanceof URL)i=px(i);return of.call(this,i,o)};
var ox=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(u);return ox.apply(this,arguments)};
function wpre(C){var OU=self.URL,P=C.P,B=C.B;
function px(u){try{if(u instanceof OU)u=u.href;else if(u&&typeof u==="object"&&u.url)u=u.url;if(typeof u!=="string")return u;var t=u.trim();
if(!t||/^(data:|blob:|javascript:|about:)/i.test(t)||t.indexOf(P)===0)return u;
var a=new OU(t,B);if(C.H&&a.origin===C.H)a=new OU(a.pathname+a.search+a.hash,B);
if(a.protocol!=="http:"&&a.protocol!=="https:")return u;return P+"/"+a.protocol.slice(0,-1)+"/"+a.host+a.pathname+a.search+a.hash}catch(e){return u}}
var f=self.fetch;if(f)self.fetch=function(i,o){if(i&&typeof i==="object"&&!(i instanceof OU)&&i.url){var r=px(i.url);if(r!==i.url)i=new Request(r,i)}else i=px(i);return f.call(this,i,o)};
if(self.XMLHttpRequest){var xo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){arguments[1]=px(u);return xo.apply(this,arguments)}}
if(self.importScripts){var is=self.importScripts;self.importScripts=function(){return is.apply(this,[].map.call(arguments,px))}}
wrapW(self,C,px);}
/* blob:/data: worker scripts are read right away (pages often revoke the blob URL the moment the Worker is created) and run behind the prelude; http(s) scripts are loaded through the proxy */
function wrapW(g,C,px){["Worker","SharedWorker"].forEach(function(k){var O=g[k];if(!O||O.__px)return;
var W=function(u,o){var s;try{s=String(u instanceof g.URL?u.href:u)}catch(e){return new O(u,o)}
var src=/^(blob:|data:)/i.test(s)?s:px(s),mod=o&&o.type==="module";
var pre="var wpre="+wpre+";\\nfunction wrapW"+String(wrapW).slice(String(wrapW).indexOf("("))+"\\nwpre("+JSON.stringify(C)+");\\n";
var MK="/*pxw*/",code;
if(src===s){var txt=null;try{var x=new XMLHttpRequest();x.open("GET",s,false);x.send();if(x.status===200||x.status===0)txt=x.responseText}catch(e){}
if(txt===null)return new O(u,o);code=txt.indexOf(MK)===0?txt:MK+pre+txt}
else code=MK+pre+(mod?"await import("+JSON.stringify(src)+");":"importScripts("+JSON.stringify(src)+");");
try{return new O(URL.createObjectURL(new Blob([code],{type:"text/javascript"})),o)}catch(e){return new O(u,o)}};
W.prototype=O.prototype;W.__px=1;try{Object.defineProperty(W,"name",{value:k})}catch(e){}g[k]=W})}
wrapW(window,{P:P,B:B,H:location.origin!=="null"?location.origin:""},px);
var sa=Element.prototype.setAttribute;Element.prototype.setAttribute=function(n,v){
var l=String(n).toLowerCase();if(this.tagName!=="IFRAME"&&(l==="src"||(l==="href"&&this.tagName==="LINK")))v=px(v);return sa.call(this,n,v)};
[[HTMLImageElement,"src"],[HTMLScriptElement,"src"],[HTMLSourceElement,"src"],[HTMLMediaElement,"src"],[HTMLLinkElement,"href"]].forEach(function(x){
var d=Object.getOwnPropertyDescriptor(x[0].prototype,x[1]);if(!d||!d.set)return;
Object.defineProperty(x[0].prototype,x[1],{configurable:true,enumerable:d.enumerable,get:d.get,set:function(v){d.set.call(this,px(v))}})});
})();</script>`;
  const esc = (v: string) => JSON.stringify(v).replace(/</g, "\\u003c");
  const rt = "<script>(" + runtime.toString() + ")(" + esc(proxy) + "," + esc(base.toString()) + ")</script>";
  if (/<head\b[^>]*>/i.test(html)) html = html.replace(/<head\b[^>]*>/i, (m) => m + shim + rt);
  else html = shim + rt + html;
  return html;
}

function decodeBody(buf: ArrayBuffer, contentType: string): string {
  const cs = /charset=["']?([\w-]+)/i.exec(contentType)?.[1] ?? "utf-8";
  try {
    return new TextDecoder(cs).decode(buf);
  } catch {
    return new TextDecoder("utf-8").decode(buf);
  }
}

// ---- Anti-block layer: browser-like requests + retry ladder ----

const CHROME = Deno.env.get("CHROME_VERSION") ?? "142"; // bump now and then; stale UAs are a bot tell
const FIREFOX = Deno.env.get("FIREFOX_VERSION") ?? "144";
const MAX_ATTEMPTS = Math.max(1, Number(Deno.env.get("MAX_ATTEMPTS") ?? "4"));
const TOTAL_BUDGET_MS = 60_000;
const RETRY_STATUS = new Set([403, 406, 503]);
const UPSTREAM_PROXY = Deno.env.get("UPSTREAM_PROXY") ?? ""; // e.g. http://user:pass@host:port

interface Profile {
  ua: string;
  ch?: Record<string, string>;
}

const chromeWin: Profile = {
  ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME}.0.0.0 Safari/537.36`,
  ch: {
    "sec-ch-ua": `"Chromium";v="${CHROME}", "Google Chrome";v="${CHROME}", "Not_A Brand";v="99"`,
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
  },
};
const firefoxWin: Profile = {
  ua: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${FIREFOX}.0) Gecko/20100101 Firefox/${FIREFOX}.0`,
};
const safariMac: Profile = {
  ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15",
};
const chromeAndroid: Profile = {
  ua: `Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${CHROME}.0.0.0 Mobile Safari/537.36`,
  ch: {
    "sec-ch-ua": `"Chromium";v="${CHROME}", "Google Chrome";v="${CHROME}", "Not_A Brand";v="99"`,
    "sec-ch-ua-mobile": "?1",
    "sec-ch-ua-platform": '"Android"',
  },
};

interface Attempt {
  p: Profile;
  ref: "origin" | "none" | "google";
  nav: boolean; // pretend to be a top-level page navigation
}

// Remembers which attempt worked for a host so the next request starts there (per warm isolate)
const GOOD = new Map<string, number>();
function orderedAttempts(host: string): Attempt[] {
  const l = ATTEMPTS.slice(0, MAX_ATTEMPTS), g = GOOD.get(host);
  return g !== undefined && g < l.length ? [l[g], ...l.filter((_, i) => i !== g)] : l;
}

// Tried in order until one isn't blocked
const ATTEMPTS: Attempt[] = [
  { p: chromeWin, ref: "origin", nav: false }, // same-site request, like a page loading its own asset
  { p: chromeWin, ref: "none", nav: true }, // typed URL / bookmark
  { p: firefoxWin, ref: "google", nav: true }, // clicked through from a search
  { p: safariMac, ref: "origin", nav: true },
  { p: chromeAndroid, ref: "none", nav: true },
];

let upstreamClient: unknown;
function getClient(): unknown {
  if (!UPSTREAM_PROXY) return undefined;
  if (upstreamClient === undefined) {
    try {
      // deno-lint-ignore no-explicit-any
      upstreamClient = (Deno as any).createHttpClient({ proxy: { url: UPSTREAM_PROXY } });
    } catch (e) {
      console.error("UPSTREAM_PROXY unusable:", e);
      upstreamClient = null;
    }
  }
  return upstreamClient ?? undefined;
}

function buildHeaders(
  caller: Headers,
  a: Attempt,
  url: URL,
  dest: string,
  mode: string,
  cookie: string,
): Headers {
  const h = new Headers(caller);
  h.set("user-agent", a.p.ua);

  const nav = a.nav || mode === "navigate";
  if (nav) {
    h.set(
      "accept",
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    );
    h.set("upgrade-insecure-requests", "1");
    h.set("sec-fetch-user", "?1");
  } else if (!h.has("accept")) {
    h.set("accept", "*/*");
  }
  if (!h.has("accept-language")) h.set("accept-language", "en-US,en;q=0.9");
  if (a.p.ch) for (const [k, v] of Object.entries(a.p.ch)) h.set(k, v);

  h.set("sec-fetch-dest", nav ? "document" : (dest || "empty"));
  h.set("sec-fetch-mode", nav ? "navigate" : (mode || "cors"));

  let site = "same-origin";
  if (a.ref === "origin") h.set("referer", url.origin + "/");
  else if (a.ref === "google") {
    h.set("referer", "https://www.google.com/");
    site = "cross-site";
  } else site = "none";
  h.set("sec-fetch-site", site);

  h.delete("cookie");
  if (cookie) h.set("cookie", cookie);
  return h;
}

interface FollowResult {
  res: Response;
  current: URL;
  method: string;
  tooMany: boolean;
  events: [string, string | null][]; // Set-Cookie changes for the requested host, echoed to the client jar
}

/** One full attempt: follow redirects manually (re-checking SSRF each hop) with a per-request cookie jar. */
async function fetchFollow(
  target: URL,
  method: string,
  caller: Headers,
  body: ArrayBuffer | undefined,
  a: Attempt,
  dest: string,
  mode: string,
  fwdCookie: string,
  viaProxy: boolean,
): Promise<FollowResult> {
  const jar = new Map<string, Map<string, string>>(); // host -> name -> value (never shared between requests)
  let current = target;
  let m = method;
  let res!: Response;
  const seen = new Set<string>(); // url + cookies at each hop: the same pair twice is a real loop
  const events: [string, string | null][] = [];

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    await assertSafeTarget(current);

    const parts: string[] = [];
    if (fwdCookie && current.hostname === target.hostname) parts.push(fwdCookie);
    for (const [k, v] of jar.get(current.hostname) ?? []) parts.push(`${k}=${v}`);

    const headers = buildHeaders(caller, a, current, dest, mode, parts.join("; "));

    // Timeout covers waiting for headers only, so large bodies can stream
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), TIMEOUT_MS);
    try {
      // deno-lint-ignore no-explicit-any
      const init: any = {
        method: m,
        headers,
        body: m === "GET" || m === "HEAD" ? undefined : body,
        redirect: "manual",
        signal: ac.signal,
      };
      const client = viaProxy ? getClient() : undefined;
      if (client) init.client = client;
      res = await fetch(current.toString(), init);
    } finally {
      clearTimeout(timer);
    }

    // Remember cookies set along the redirect chain (anti-bot flows often depend on this)
    // deno-lint-ignore no-explicit-any
    const setCookies: string[] = (res.headers as any).getSetCookie?.() ?? [];
    for (const line of setCookies) {
      const nv = line.split(";")[0];
      const eq = nv.indexOf("=");
      if (eq < 1) continue;
      const host = current.hostname;
      if (!jar.has(host)) jar.set(host, new Map());
      const cn = nv.slice(0, eq).trim(), cv = nv.slice(eq + 1).trim();
      const gone = /;\s*max-age\s*=\s*(0|-)/i.test(line);
      if (gone) jar.get(host)!.delete(cn);
      else jar.get(host)!.set(cn, cv);
      if (host === target.hostname) events.push([cn, gone ? null : cv]);
    }

    const loc = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && loc) {
      try {
        res.body?.cancel();
      } catch { /* ignore */ }
      current = new URL(loc, current);
      const sig = current.toString() + "|" + [...(jar.get(current.hostname) ?? [])].join(";");
      if (seen.has(sig)) return { res, current, method: m, tooMany: true, events };
      seen.add(sig);
      if (res.status === 303 || ((res.status === 301 || res.status === 302) && m === "POST")) m = "GET";
      continue;
    }
    return { res, current, method: m, tooMany: false, events };
  }
  return { res, current, method: m, tooMany: true, events };
}

const STRIP_REQ = new Set([
  "host", "connection", "content-length", "origin", "referer", "cookie", "user-agent",
  "x-target-url", "x-proxy-key", "x-real-ip", "cf-connecting-ip", "x-deno-subhost",
  "x-deno-execution-id", "apikey", "x-client-info", "te", "upgrade-insecure-requests",
  "accept-encoding",
]);
// sb-*, sec-* (browser fetch metadata for the proxy hop, not the target), x-supabase-*, x-forward* (x-forwarded-for etc.)
const STRIP_REQ_PREFIX = ["sb-", "sec-", "x-supabase", "x-forward"];

const STRIP_RES = new Set([
  "content-encoding", "content-length", "transfer-encoding", "connection",
  "access-control-allow-origin", "access-control-allow-methods",
  "access-control-allow-headers", "access-control-expose-headers",
  "content-security-policy", "content-security-policy-report-only",
  "x-frame-options", "cross-origin-resource-policy", "cross-origin-opener-policy",
  "cross-origin-embedder-policy", "set-cookie",
]);

Deno.serve(async (req: Request) => {
  const cors = corsHeaders(req);

  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

  const fail = (status: number, msg: string) => {
    const h = new Headers(cors);
    h.set("Content-Type", "application/json");
    return new Response(JSON.stringify({ error: msg }), { status, headers: h });
  };

  if (!originAllowed(req)) return fail(403, "Origin not allowed");
  if (PROXY_KEY && req.headers.get("x-proxy-key") !== PROXY_KEY) {
    return fail(401, "Bad or missing x-proxy-key");
  }

  const reqUrl = new URL(req.url);
  // Path form first (/https/host/path?query), then the old ?url= form and the x-target-url header.
  // Shortcut: ?search=cats  ->  DuckDuckGo results for "cats"
  const pathTarget = targetFromPath(reqUrl.pathname);
  const searchQ = pathTarget ? null : reqUrl.searchParams.get("search");
  const raw = pathTarget
    ? pathTarget.raw + reqUrl.search
    : reqUrl.searchParams.get("url") ?? req.headers.get("x-target-url") ??
      (searchQ ? "https://duckduckgo.com/?q=" + encodeURIComponent(searchQ) : null);
  if (!raw) {
    return fail(
      400,
      "Missing target. Use " + proxyBase(reqUrl) + "/https/example.com/ or ?url=" +
        encodeURIComponent("https://example.com"),
    );
  }
  const noRewrite = !pathTarget && reqUrl.searchParams.get("raw") === "1";

  let target: URL;
  try {
    target = new URL(raw);
  } catch {
    return fail(400, "Invalid target URL");
  }

  // What the caller's browser says it is doing (img/link/script/fetch...); we pass the gist on
  const callerDest = req.headers.get("sec-fetch-dest") ?? "";
  const callerMode = req.headers.get("sec-fetch-mode") ?? "";

  // Proxied mirrors (e.g. YouTube -> Invidious): fetch the mirror's page through this proxy
  const proxiedMirror = mirrorFor(target, MIRRORS);
  if (proxiedMirror) target = new URL(proxiedMirror);

  // Redirect mirrors: send the browser to the mirror instead of proxying
  const mirror = redirectFor(target);
  if (mirror) {
    const h = new Headers(cors);
    h.set("x-redirect-to", mirror);
    const wantsJson = !pathTarget && reqUrl.searchParams.get("json") === "1";
    const isNav = callerMode === "navigate" || ["iframe", "document", "frame"].includes(callerDest);

    if (isNav && !wantsJson) {
      h.set("location", mirror);
      return new Response(null, { status: 302, headers: h });
    }
    if (wantsJson) {
      h.set("content-type", "application/json");
      return new Response(JSON.stringify({ redirect: mirror }), { status: 200, headers: h });
    }
    // Default: an HTML page that sends the browser to the mirror
    // (works when loaded as a page, iframe src or srcdoc; not when inserted via innerHTML)
    const safe = mirror.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
    h.set("content-type", "text/html; charset=utf-8");
    return new Response(
      `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=${safe}">` +
        `<script>location.replace(${JSON.stringify(mirror).replace(/</g, "\\u003c")})</script>` +
        `<a href="${safe}">Continue</a>`,
      { status: 200, headers: h },
    );
  }

  // Optional: caller can supply cookies / auth for the target explicitly
  const fwdCookie = req.headers.get("x-forward-cookie") ?? "";
  const fwdAuth = req.headers.get("x-forward-authorization");

  // Forward headers
  const headers = new Headers();
  req.headers.forEach((v, k) => {
    const lk = k.toLowerCase();
    if (STRIP_REQ.has(lk) || STRIP_REQ_PREFIX.some((p) => lk.startsWith(p))) return;
    headers.set(k, v);
  });
  if (fwdAuth) headers.set("authorization", fwdAuth);
  else headers.delete("authorization");

  const hasBody = !["GET", "HEAD"].includes(req.method);
  const body = hasBody ? await req.arrayBuffer() : undefined;

  try {
    await assertSafeTarget(target); // fail fast, no retries for blocked targets

    // Retry ladder (only for idempotent requests): different browser identity each time
    const canRetry = req.method === "GET" || req.method === "HEAD";
    const plan: { a: Attempt; via: boolean }[] = canRetry
      ? orderedAttempts(target.hostname).map((a) => ({ a, via: false }))
      : [{ a: ATTEMPTS[0], via: false }];
    // Last resort: same request through a residential/upstream proxy, if configured
    if (canRetry && getClient()) plan.push({ a: ATTEMPTS[1], via: true });

    let result: FollowResult | null = null;
    let lastErr = "";
    let tried = 0;
    let winner: Attempt | null = null;
    const started = Date.now();

    for (const step of plan) {
      if (tried > 0 && Date.now() - started > TOTAL_BUDGET_MS) break;
      tried++;
      let r: FollowResult;
      try {
        r = await fetchFollow(
          target, req.method, headers, body, step.a, callerDest, callerMode, fwdCookie, step.via,
        );
      } catch (e) {
        const msg = e instanceof Error ? e.message : "Proxy error";
        if (/^(Blocked|Only http|Target host)/.test(msg)) throw e; // safety errors are never retried
        lastErr = msg;
        continue;
      }
      if (result) {
        try {
          result.res.body?.cancel();
        } catch { /* ignore */ }
      }
      result = r;
      winner = step.a;
      if (r.tooMany || !RETRY_STATUS.has(r.res.status)) break;
    }

    if (!result) return fail(502, lastErr || "No response");
    if (result.tooMany) return fail(502, "Too many redirects");

    if (winner && !RETRY_STATUS.has(result.res.status)) {
      const wi = ATTEMPTS.indexOf(winner);
      if (GOOD.get(target.hostname) !== wi) {
        if (GOOD.size > 500) GOOD.clear();
        GOOD.set(target.hostname, wi);
      }
    }

    const { res, current } = result;

    const out = new Headers(cors);
    res.headers.forEach((v, k) => {
      if (!STRIP_RES.has(k.toLowerCase())) out.set(k, v);
    });
    out.set("x-final-url", current.toString());
    out.set("x-proxy-attempts", String(tried));
    out.set("x-upstream-status", String(res.status));
    if (result.events.length) {
      const v = encodeURIComponent(JSON.stringify(result.events));
      if (v.length < 6000) out.set("x-set-cookie", v);
    }

    // Rewrite HTML and CSS so every subresource also goes through the proxy
    const ct = res.headers.get("content-type") ?? "";
    const isHtml = /text\/html|application\/xhtml\+xml/i.test(ct);
    const isCss = /text\/css/i.test(ct);
    const partial = res.status === 206 || req.headers.has("range");
    if (!noRewrite && !partial && req.method === "GET" && res.status < 300 && (isHtml || isCss)) {
      const buf = await res.arrayBuffer();
      if (buf.byteLength <= MAX_REWRITE_BYTES) {
        const text = decodeBody(buf, ct);
        const proxy = proxyBase(reqUrl);
        const rewritten = isHtml ? rewriteHtml(text, current, proxy) : rewriteCss(text, current, proxy);
        out.set("content-type", (isHtml ? "text/html" : "text/css") + "; charset=utf-8");
        out.delete("etag");
        out.delete("last-modified");
        return new Response(rewritten, { status: res.status, statusText: res.statusText, headers: out });
      }
      return new Response(buf, { status: res.status, statusText: res.statusText, headers: out });
    }

    // Body is passed through as-is: keep its length unless fetch() decompressed it
    const len = res.headers.get("content-length");
    if (len && !res.headers.get("content-encoding")) out.set("content-length", len);
    if (!out.has("accept-ranges") && res.status === 200 && len) out.set("accept-ranges", res.headers.get("accept-ranges") ?? "bytes");

    // WebAssembly.compileStreaming / instantiateStreaming insist on application/wasm
    let outBody: BodyInit | null = res.body;
    const ctl = ct.split(";")[0].trim().toLowerCase();
    if (/\.wasm$/i.test(current.pathname)) {
      out.set("content-type", "application/wasm");
    } else if (
      res.body && res.status === 200 &&
      (ctl === "" || ctl === "application/octet-stream" || ctl === "binary/octet-stream" || ctl === "text/plain")
    ) {
      // Generic type: peek at the first bytes for the wasm magic number (\0asm)
      const reader = res.body.getReader();
      const first = await reader.read();
      const v = first.value;
      if (v && v.length >= 4 && v[0] === 0x00 && v[1] === 0x61 && v[2] === 0x73 && v[3] === 0x6d) {
        out.set("content-type", "application/wasm");
      }
      outBody = new ReadableStream<Uint8Array>({
        start(c) {
          if (v) c.enqueue(v);
          if (first.done) c.close();
        },
        async pull(c) {
          if (first.done) return;
          const n = await reader.read();
          if (n.done) c.close();
          else c.enqueue(n.value);
        },
        cancel(reason) {
          return reader.cancel(reason);
        },
      });
    }

    return new Response(outBody, { status: res.status, statusText: res.statusText, headers: out });
  } catch (e) {
    const message = e instanceof Error ? e.message : "Proxy error";
    console.error("Proxy fetch failed:", target.toString(), message, e);
    return fail(500, message);
  }
});

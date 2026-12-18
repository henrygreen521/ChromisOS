// Game downloads: browser -> this Supabase function -> GitHub release -> back to the browser.
// GitHub doesn't let web pages download release files directly (no CORS), so this passes them through.
// It only serves .html files from the one release below, so it can't be used as an open proxy.
//
// Usage:  https://<project-ref>.supabase.co/functions/v1/games?file=limeplayground.html
// Deploy with JWT verification OFF:  supabase functions deploy games --no-verify-jwt

const RELEASE = "https://github.com/henrygreen521/ChromisOS/releases/download/games-1.0/";
const CORS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, HEAD, OPTIONS",
  "access-control-allow-headers": "*",
  "access-control-expose-headers": "content-length",
  "access-control-max-age": "86400",
};
const fail = (status: number, msg: string) =>
  new Response(msg, { status, headers: { ...CORS, "content-type": "text/plain; charset=utf-8" } });

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  if (req.method !== "GET" && req.method !== "HEAD") return fail(405, "Method not allowed");
  const file = new URL(req.url).searchParams.get("file") ?? "";
  if (!/^[a-z0-9][a-z0-9.-]*\.html$/i.test(file)) return fail(400, "Bad file name");
  let up: Response;
  try {
    up = await fetch(RELEASE + file, { method: req.method, signal: req.signal });
  } catch {
    return fail(502, "Couldn't reach GitHub");
  }
  if (!up.ok) {
    await up.body?.cancel();
    return fail(up.status === 404 ? 404 : 502, "GitHub answered " + up.status);
  }
  const headers = new Headers(CORS);
  // plain bytes, never shown as a page on the Supabase domain
  headers.set("content-type", "application/octet-stream");
  headers.set("x-content-type-options", "nosniff");
  headers.set("cache-control", "public, max-age=86400, no-transform");
  const len = up.headers.get("content-length");
  if (len && !up.headers.get("content-encoding")) headers.set("content-length", len);
  return new Response(up.body, { status: 200, headers });
});

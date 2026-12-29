// HTTP response helpers for the Worker.

export function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...headers },
  });
}

export function err(code, status = 400, detail) {
  const body = { error: code };
  if (detail !== undefined) body.detail = typeof detail === 'string' ? detail : JSON.stringify(detail);
  return json(body, status);
}

export function html(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
  });
}

export function text(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8', ...headers },
  });
}

// Attach Set-Cookie headers to an existing Response (Workers Responses are
// immutable, so we rebuild). Pass the original body through untouched.
export function withCookies(resp, cookies) {
  if (!cookies || cookies.length === 0) return resp;
  const byName = new Map();
  const order = [];
  for (const c of cookies) {
    const eq = String(c).indexOf('=');
    const name = eq > 0 ? String(c).slice(0, eq).trim() : String(c);
    if (!byName.has(name)) order.push(name);
    byName.set(name, c);
  }
  const h = new Headers(resp.headers);
  for (const name of order) h.append('Set-Cookie', byName.get(name));
  return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: h });
}

export function redirect(location, status = 302, cookies) {
  const h = new Headers({ location });
  const resp = new Response(null, { status, headers: h });
  return cookies ? withCookies(resp, cookies) : resp;
}

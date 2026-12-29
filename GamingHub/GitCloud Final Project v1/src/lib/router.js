// Minimal pattern router: method + '/api/repos/:id' style patterns with params.

export function matchPath(pattern, pathname) {
  const pp = pattern.split('/').filter(Boolean);
  const ap = pathname.split('/').filter(Boolean);
  if (pp.length !== ap.length) return null;
  const params = {};
  for (let i = 0; i < pp.length; i++) {
    if (pp[i].startsWith(':')) {
      try { params[pp[i].slice(1)] = decodeURIComponent(ap[i]); }
      catch { return null; }
    } else if (pp[i] !== ap[i]) return null;
  }
  return params;
}

export function findRoute(routes, method, pathname) {
  for (const r of routes) {
    if (r.method !== '*' && r.method !== method) continue;
    const params = matchPath(r.pattern, pathname);
    if (params) return { route: r, params };
  }
  return null;
}

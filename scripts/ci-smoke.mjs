import assert from 'node:assert/strict';

const base = process.env.API_URL || 'http://localhost:3001';

async function request(path, { method = 'GET', body, headers = {}, cookie } = {}) {
  const finalHeaders = { ...headers };
  if (body !== undefined) finalHeaders['Content-Type'] = 'application/json';
  if (cookie) finalHeaders.Cookie = cookie;

  const res = await fetch(`${base}${path}`, {
    method,
    headers: finalHeaders,
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = text;
  }

  return { status: res.status, body: json, headers: res.headers };
}

function getCookie(res, name) {
  for (const cookie of res.headers.getSetCookie?.() ?? []) {
    const [pair] = cookie.split(';');
    const [key, ...rest] = pair.split('=');
    if (key === name) return rest.join('=');
  }
  return null;
}

const email = `ci-smoke-${Date.now()}@example.com`;
const password = 'StrongPass!12345';

const health = await request('/health');
assert.equal(health.status, 200);

const registered = await request('/api/auth/register', {
  method: 'POST',
  body: { name: 'CI Smoke User', email, password },
});
assert.equal(registered.status, 201);
assert.equal(registered.body.data.tokenType, 'Bearer');

const accessToken = registered.body.data.accessToken;
const csrfToken = registered.body.data.csrfToken;
const refreshToken = getCookie(registered, 'refresh_token');
assert.ok(accessToken && csrfToken && refreshToken);

const setCookie = registered.headers.getSetCookie().join(';');
assert.match(setCookie, /HttpOnly/i);
assert.match(setCookie, /SameSite=Strict/i);

const me = await request('/api/users/me', {
  headers: { Authorization: `Bearer ${accessToken}` },
});
assert.equal(me.status, 200);
assert.equal(me.body.data.email, email);

const login = await request('/api/auth/login', {
  method: 'POST',
  body: { email, password },
});
assert.equal(login.status, 200);
const loginCsrf = login.body.data.csrfToken;
const loginRefresh = getCookie(login, 'refresh_token');
assert.ok(loginCsrf && loginRefresh);

const missingCsrf = await request('/api/auth/refresh', {
  method: 'POST',
  cookie: `refresh_token=${loginRefresh}`,
});
assert.equal(missingCsrf.status, 403);

const refreshed = await request('/api/auth/refresh', {
  method: 'POST',
  headers: { 'X-CSRF-Token': loginCsrf },
  cookie: `refresh_token=${loginRefresh}`,
});
assert.equal(refreshed.status, 200);
const refresh2 = getCookie(refreshed, 'refresh_token');
const csrf2 = refreshed.body.data.csrfToken;
assert.ok(refresh2 && csrf2 && refresh2 !== loginRefresh);

const replay = await request('/api/auth/refresh', {
  method: 'POST',
  headers: { 'X-CSRF-Token': loginCsrf },
  cookie: `refresh_token=${loginRefresh}`,
});
assert.equal(replay.status, 401);

const familyRevoked = await request('/api/auth/refresh', {
  method: 'POST',
  headers: { 'X-CSRF-Token': csrf2 },
  cookie: `refresh_token=${refresh2}`,
});
assert.equal(familyRevoked.status, 401);

const algNoneToken = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT', kid: 'auth-rs256-2026-01' })).toString('base64url')}.${Buffer.from(JSON.stringify({ sub: registered.body.data.user.id, type: 'access', ver: 0, iss: 'interships-login-api', aud: 'interships-login-client', jti: 'ci-unsigned', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 900 })).toString('base64url')}.`;
const algNone = await request('/api/users/me', {
  headers: { Authorization: `Bearer ${algNoneToken}` },
});
assert.equal(algNone.status, 401);

const logoutAll = await request('/api/auth/logout-all', {
  method: 'POST',
  headers: { Authorization: `Bearer ${accessToken}` },
});
assert.equal(logoutAll.status, 204);

const revokedAccess = await request('/api/users/me', {
  headers: { Authorization: `Bearer ${accessToken}` },
});
assert.equal(revokedAccess.status, 401);

console.log('Login System API smoke test passed');

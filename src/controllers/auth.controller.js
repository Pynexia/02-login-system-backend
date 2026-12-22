import * as authService from '../services/auth.service.js';
import { clearRefreshCookie, setRefreshCookie } from '../utils/cookies.js';
import { REFRESH_COOKIE_NAME } from '../utils/token.util.js';
import { toUserView } from '../views/user.view.js';

function toAuthResponse(session) {
  return {
    user: toUserView(session.user),
    accessToken: session.accessToken,
    csrfToken: session.csrfToken,
    tokenType: 'Bearer',
    expiresIn: session.expiresIn,
  };
}

export async function register(req, res) {
  const session = await authService.register(req.validated.body);
  setRefreshCookie(res, session.refreshToken);
  res.status(201).json({ success: true, data: toAuthResponse(session) });
}

export async function login(req, res) {
  const session = await authService.login(req.validated.body);
  setRefreshCookie(res, session.refreshToken);
  res.status(200).json({ success: true, data: toAuthResponse(session) });
}

export async function refresh(req, res) {
  try {
    const session = await authService.refreshSession(req.cookies?.[REFRESH_COOKIE_NAME], req.csrfToken);
    setRefreshCookie(res, session.refreshToken);
    res.status(200).json({ success: true, data: toAuthResponse(session) });
  } catch (error) {
    clearRefreshCookie(res);
    throw error;
  }
}

export async function logout(req, res) {
  try {
    await authService.logout(req.cookies?.[REFRESH_COOKIE_NAME], req.csrfToken);
  } finally {
    clearRefreshCookie(res);
  }
  res.status(204).send();
}

export async function logoutAll(req, res) {
  await authService.logoutAll(req.user.id);
  clearRefreshCookie(res);
  res.status(204).send();
}

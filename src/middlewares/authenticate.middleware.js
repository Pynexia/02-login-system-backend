import { ApiError } from '../utils/ApiError.js';
import { verifyAccessToken } from '../utils/jwt.util.js';
import { User } from '../models/index.js';

export async function authenticate(req, res, next) {
  const header = req.get('Authorization');
  let payload;

  try {
    const parts = (header ?? '').trim().split(/\s+/);
    if (parts.length !== 2 || parts[0] !== 'Bearer') {
      throw new Error('Missing bearer token');
    }
    payload = verifyAccessToken(parts[1]);
  } catch {
    res.set('WWW-Authenticate', 'Bearer');
    return next(new ApiError(401, 'Authentication required'));
  }

  const user = await User.findByPk(payload.sub);

  if (!user || !user.isActive || user.tokenVersion !== payload.ver) {
    res.set('WWW-Authenticate', 'Bearer');
    return next(new ApiError(401, 'Authentication required'));
  }

  req.user = user;
  req.auth = { jti: payload.jti, exp: payload.exp };
  return next();
}

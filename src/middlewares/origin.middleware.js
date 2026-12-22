import { ApiError } from '../utils/ApiError.js';

export function enforceAllowedOrigin(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();

  const origin = req.get('Origin');
  if (origin && !req.app.locals.corsOrigins.includes(origin)) {
    return next(new ApiError(403, 'Origin not allowed'));
  }
  return next();
}

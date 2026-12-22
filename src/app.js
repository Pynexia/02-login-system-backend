import express from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { env } from './config/env.js';
import { sequelize } from './models/index.js';
import apiRoutes from './routes/index.js';
import { requireJson } from './middlewares/requireJson.middleware.js';
import { enforceAllowedOrigin } from './middlewares/origin.middleware.js';
import { notFound } from './middlewares/notFound.middleware.js';
import { errorHandler } from './middlewares/error.middleware.js';
import { ApiError } from './utils/ApiError.js';
import { asyncHandler } from './utils/asyncHandler.js';

const app = express();

app.disable('x-powered-by');
app.set('trust proxy', env.TRUST_PROXY ? 1 : false);
app.locals.corsOrigins = env.CORS_ORIGINS;

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        baseUri: ["'none'"],
        frameAncestors: ["'none'"],
        formAction: ["'none'"],
      },
    },
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  }),
);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || env.CORS_ORIGINS.includes(origin)) return callback(null, true);
      return callback(new ApiError(403, 'Origin not allowed by CORS'));
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    credentials: true,
    maxAge: 600,
  }),
);

app.use(cookieParser());
app.use(express.json({ limit: '16kb', strict: true }));
app.use(requireJson);
app.use(enforceAllowedOrigin);

function rateLimiter(max) {
  return rateLimit({
    windowMs: env.RATE_LIMIT_WINDOW_MINUTES * 60 * 1000,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    handler(req, res, next) {
      next(new ApiError(429, 'Too many requests, please try again later'));
    },
  });
}

app.get(
  '/health',
  asyncHandler(async (req, res) => {
    await sequelize.authenticate();
    res.status(200).json({ status: 'ok' });
  }),
);

app.use('/api', rateLimiter(env.RATE_LIMIT_MAX));
app.use(['/api/auth/register', '/api/auth/login'], rateLimiter(env.AUTH_RATE_LIMIT_MAX));
app.use('/api/auth/refresh', rateLimiter(env.REFRESH_RATE_LIMIT_MAX));
app.use('/api', apiRoutes);

app.use(notFound);
app.use(errorHandler);

export default app;

import { ZodError } from 'zod';
import { ApiError } from '../utils/ApiError.js';

function validationDetails(issues) {
  return issues.map((issue) => ({
    field: issue.path.join('.') || 'body',
    message: issue.message,
  }));
}

export function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);

  let statusCode = 500;
  let message = 'Internal server error';
  let details;

  if (err instanceof ApiError) {
    statusCode = err.statusCode;
    message = err.message;
    details = err.details;
  } else if (err instanceof ZodError) {
    statusCode = 422;
    message = 'Validation failed';
    details = validationDetails(err.issues);
  } else if (err?.name === 'SequelizeUniqueConstraintError') {
    statusCode = 409;
    message = 'Resource already exists';
  } else if (err?.name === 'SequelizeValidationError') {
    statusCode = 422;
    message = 'Validation failed';
  } else if (err?.type === 'entity.too.large') {
    statusCode = 413;
    message = 'Request body too large';
  } else if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    statusCode = 400;
    message = 'Malformed JSON body';
  } else if (err?.message === 'Origin not allowed by CORS') {
    statusCode = 403;
    message = 'Origin not allowed';
  }

  if (statusCode >= 500) {
    console.error('[error]', err);
  }

  res.status(statusCode).json({
    success: false,
    message,
    ...(details ? { errors: details } : {}),
  });
}

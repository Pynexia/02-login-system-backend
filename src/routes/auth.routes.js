import { Router } from 'express';
import { login, logout, logoutAll, refresh, register } from '../controllers/auth.controller.js';
import { authenticate } from '../middlewares/authenticate.middleware.js';
import { requireCsrfHeader } from '../middlewares/csrf.middleware.js';
import { validate } from '../middlewares/validate.middleware.js';
import { asyncHandler } from '../utils/asyncHandler.js';
import { loginSchema, registerSchema } from '../validators/auth.validator.js';

const router = Router();

router.post('/register', validate({ body: registerSchema }), asyncHandler(register));
router.post('/login', validate({ body: loginSchema }), asyncHandler(login));
router.post('/refresh', requireCsrfHeader, asyncHandler(refresh));
router.post('/logout', requireCsrfHeader, asyncHandler(logout));
router.post('/logout-all', asyncHandler(authenticate), asyncHandler(logoutAll));

export default router;

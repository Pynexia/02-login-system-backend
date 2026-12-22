import { Router } from 'express';
import { getMe } from '../controllers/user.controller.js';
import { authenticate } from '../middlewares/authenticate.middleware.js';
import { asyncHandler } from '../utils/asyncHandler.js';

const router = Router();

router.get('/me', asyncHandler(authenticate), asyncHandler(getMe));

export default router;

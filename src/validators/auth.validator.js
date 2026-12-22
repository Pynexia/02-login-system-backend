import { z } from 'zod';

const emailSchema = z
  .string({ required_error: 'Email is required', invalid_type_error: 'Email must be a string' })
  .trim()
  .toLowerCase()
  .max(254, 'Email cannot exceed 254 characters')
  .email('A valid email address is required');

const hasValidByteLength = (value) => Buffer.byteLength(value, 'utf8') <= 72;

const passwordSchema = z
  .string({ required_error: 'Password is required', invalid_type_error: 'Password must be a string' })
  .min(12, 'Password must be at least 12 characters')
  .max(128, 'Password cannot exceed 128 characters')
  .refine(hasValidByteLength, { message: 'Password must be at most 72 UTF-8 bytes' })
  .refine(
    (value) =>
      /[a-z]/.test(value) &&
      /[A-Z]/.test(value) &&
      /\d/.test(value) &&
      /[^A-Za-z0-9]/.test(value),
    {
      message: 'Password must include uppercase, lowercase, number and symbol characters',
    },
  );

const nameSchema = z
  .string({ required_error: 'Name is required', invalid_type_error: 'Name must be a string' })
  .trim()
  .min(2, 'Name must be at least 2 characters')
  .max(100, 'Name cannot exceed 100 characters')
  .regex(/^[\p{L}\p{M}][\p{L}\p{M}\s'.-]*$/u, 'Name contains invalid characters');

export const registerSchema = z
  .object({
    name: nameSchema,
    email: emailSchema,
    password: passwordSchema,
  })
  .strict();

export const loginSchema = z
  .object({
    email: emailSchema,
    password: z
      .string({ required_error: 'Password is required', invalid_type_error: 'Password must be a string' })
      .min(1, 'Password is required')
      .max(128, 'Password cannot exceed 128 characters')
      .refine(hasValidByteLength, { message: 'Password must be at most 72 UTF-8 bytes' }),
  })
  .strict();

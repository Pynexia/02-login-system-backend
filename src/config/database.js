import { Sequelize } from 'sequelize';
import { env } from './env.js';

export const sequelize = new Sequelize(env.DB_NAME, env.DB_USER, env.DB_PASSWORD, {
  host: env.DB_HOST,
  port: env.DB_PORT,
  dialect: 'postgres',
  logging: false,
  dialectOptions: env.DB_SSL
    ? {
        ssl: {
          require: true,
          rejectUnauthorized: env.DB_SSL_REJECT_UNAUTHORIZED,
        },
      }
    : undefined,
  define: {
    underscored: true,
    freezeTableName: true,
  },
  pool: {
    max: env.DB_POOL_MAX,
    min: 0,
    acquire: 30000,
    idle: 10000,
  },
});

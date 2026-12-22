import { sequelize } from '../config/database.js';
import { User } from './user.model.js';
import { RefreshToken } from './refreshToken.model.js';

User.hasMany(RefreshToken, {
  foreignKey: 'userId',
  as: 'refreshTokens',
  onDelete: 'CASCADE',
});

RefreshToken.belongsTo(User, {
  foreignKey: 'userId',
  as: 'user',
  onDelete: 'CASCADE',
});

export { sequelize, User, RefreshToken };

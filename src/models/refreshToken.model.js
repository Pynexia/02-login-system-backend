import { DataTypes, Model } from 'sequelize';
import { sequelize } from '../config/database.js';

export class RefreshToken extends Model {}

RefreshToken.init(
  {
    id: {
      type: DataTypes.UUID,
      defaultValue: DataTypes.UUIDV4,
      primaryKey: true,
    },
    userId: {
      type: DataTypes.UUID,
      allowNull: false,
    },
    tokenHash: {
      type: DataTypes.STRING(64),
      allowNull: false,
      unique: true,
    },
    csrfTokenHash: {
      type: DataTypes.STRING(64),
      allowNull: false,
    },
    familyId: {
      type: DataTypes.UUID,
      allowNull: false,
    },
    expiresAt: {
      type: DataTypes.DATE,
      allowNull: false,
    },
    revokedAt: {
      type: DataTypes.DATE,
      allowNull: true,
    },
  },
  {
    sequelize,
    modelName: 'RefreshToken',
    tableName: 'refresh_tokens',
    updatedAt: false,
    indexes: [
      { fields: ['user_id'] },
      { fields: ['family_id'] },
      { fields: ['expires_at'] },
    ],
  },
);

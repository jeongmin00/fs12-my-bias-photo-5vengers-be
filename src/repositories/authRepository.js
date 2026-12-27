import prisma from '../config/prisma.js';
import { REFRESH_TOKEN_GRACE_MS } from '../constants/tokenConfig.js';

const findUserByEmail = (email) => prisma.user.findUnique({ where: { email } });

const findUserByNickname = (nickname) =>
  prisma.user.findUnique({ where: { nickname } });

const findUserById = (id) => prisma.user.findUnique({ where: { id } });

// Google OAuth 유저 조회
const findUserByProviderId = (providerId) =>
  prisma.user.findUnique({
    where: { provider_providerId: { provider: 'GOOGLE', providerId } },
  });

const createUser = (data) =>
  prisma.user.create({
    data: {
      ...data,
      userPoint: {
        create: { point: 0 },
      },
    },
  });

const findRefreshToken = (token) =>
  prisma.refreshToken.findUnique({
    where: { token },
  });

const deleteRefreshToken = (token) =>
  prisma.refreshToken.deleteMany({ where: { token } });

// 같은 유저의 토큰 변경(로그인, 재발급, 로그아웃)을 한 번에 하나씩 처리한다
const lockUser = (tx, userId) =>
  tx.$queryRaw`SELECT id FROM users WHERE id = ${userId}::uuid FOR UPDATE`;

const deleteRefreshTokensByUserId = (userId) =>
  prisma.$transaction(async (tx) => {
    await lockUser(tx, userId);
    await tx.refreshToken.deleteMany({ where: { userId } });
  });

// 기존 토큰 삭제 + 새 토큰 저장을 단일 트랜잭션으로 처리
// delete -> save 사이에 서버 장애 발생 시 사용자가 강제 로그아웃되는 문제 방지
const replaceRefreshToken = (userId, token, expiresAt) =>
  prisma.$transaction(async (tx) => {
    await lockUser(tx, userId);
    await tx.refreshToken.deleteMany({ where: { userId } });
    await tx.refreshToken.create({ data: { userId, token, expiresAt } });
  });

/**
 * 쓰던 토큰을 '교체됨'으로 표시하고 새 토큰을 저장한다.
 * 교체된 토큰을 바로 지우면 재사용인지 알 수 없어서 만료될 때까지 남겨 둔다.
 *
 * 반환값
 * - ROTATED: 새 토큰을 저장함
 * - CONCURRENT: 방금 교체된 토큰. 여러 탭이 동시에 요청한 것으로 본다
 * - REUSED: 교체된 지 오래된 토큰이 다시 옴. 유저의 토큰을 모두 삭제함
 * - NOT_FOUND: 로그아웃이나 다른 로그인으로 이미 삭제됨
 *
 * REUSED에서 예외를 던지면 삭제까지 롤백되므로 결과만 반환한다.
 */
const rotateRefreshToken = ({ userId, currentToken, newToken, expiresAt }) =>
  prisma.$transaction(async (tx) => {
    await lockUser(tx, userId);

    const current = await tx.refreshToken.findUnique({
      where: { token: currentToken },
    });
    if (!current) return 'NOT_FOUND';

    const now = new Date();

    if (current.rotatedAt) {
      if (now - current.rotatedAt <= REFRESH_TOKEN_GRACE_MS) {
        return 'CONCURRENT';
      }
      await tx.refreshToken.deleteMany({ where: { userId } });
      return 'REUSED';
    }

    await tx.refreshToken.deleteMany({
      where: { userId, expiresAt: { lt: now } },
    });
    await tx.refreshToken.update({
      where: { token: currentToken },
      data: { rotatedAt: now },
    });
    await tx.refreshToken.create({
      data: { userId, token: newToken, expiresAt },
    });
    return 'ROTATED';
  });

export default {
  findUserByEmail,
  findUserByNickname,
  findUserById,
  findUserByProviderId,
  createUser,
  findRefreshToken,
  deleteRefreshToken,
  deleteRefreshTokensByUserId,
  replaceRefreshToken,
  rotateRefreshToken,
};

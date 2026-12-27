import { randomUUID } from 'crypto';
import jwt from 'jsonwebtoken';
import {
  ACCESS_TOKEN_EXPIRES_IN,
  REFRESH_TOKEN_EXPIRES_IN,
  SSE_TOKEN_EXPIRES_IN,
} from '../constants/tokenConfig.js';

const SSE_AUDIENCE = 'sse';

export const signAccessToken = (payload) =>
  jwt.sign(payload, process.env.JWT_ACCESS_SECRET, {
    expiresIn: ACCESS_TOKEN_EXPIRES_IN,
  });

export const signRefreshToken = (payload) =>
  // 같은 초에 발급해도 토큰이 겹치지 않도록 jti를 넣는다
  jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
    expiresIn: REFRESH_TOKEN_EXPIRES_IN,
    jwtid: randomUUID(),
  });

export const signSseToken = (payload) =>
  jwt.sign(payload, process.env.JWT_ACCESS_SECRET, {
    expiresIn: SSE_TOKEN_EXPIRES_IN,
    audience: SSE_AUDIENCE,
  });

export const verifyAccessToken = (token) => {
  const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET);

  // SSE 토큰으로 다른 API를 호출하지 못하게 막는다
  if (payload.aud !== undefined) {
    throw new jwt.JsonWebTokenError('Access Token이 아닙니다.');
  }
  return payload;
};

export const verifySseToken = (token) =>
  jwt.verify(token, process.env.JWT_ACCESS_SECRET, { audience: SSE_AUDIENCE });

export const verifyRefreshToken = (token) =>
  jwt.verify(token, process.env.JWT_REFRESH_SECRET);

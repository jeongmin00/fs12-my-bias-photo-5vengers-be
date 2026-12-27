import { verifyAccessToken, verifySseToken } from '../libs/jwt.js';
import {
  UnauthorizedError,
  ExpiredTokenError,
  InvalidTokenError,
} from '../errors/appError.js';

/**
 * SSE 전용 인증 미들웨어
 *
 * 브라우저 기본 EventSource는 커스텀 헤더를 지원하지 않아 토큰을 주소에 붙여야 합니다.
 * 주소는 서버 로그 등에 남을 수 있으므로 ?token에는 30초짜리 SSE 전용 토큰만 받습니다.
 * 헤더를 넣을 수 있는 클라이언트는 Authorization 헤더로 Access Token을 보냅니다.
 */
export const sseAuthenticate = (req, res, next) => {
  const accessToken = req.headers.authorization?.split(' ')[1];
  const sseToken = req.query.token;

  if (!accessToken && !sseToken) {
    return next(new UnauthorizedError('토큰이 없습니다.'));
  }

  try {
    req.user = accessToken
      ? verifyAccessToken(accessToken)
      : verifySseToken(sseToken);
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return next(new ExpiredTokenError());
    }
    next(new InvalidTokenError('유효하지 않은 토큰입니다.'));
  }
};

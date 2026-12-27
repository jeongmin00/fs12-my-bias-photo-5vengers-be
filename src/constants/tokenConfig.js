export const REFRESH_TOKEN_EXPIRES_MS = 7 * 24 * 60 * 60 * 1000;
export const ACCESS_TOKEN_EXPIRES_IN = '15m';
export const REFRESH_TOKEN_EXPIRES_IN = '7d';

// SSE 주소에 붙는 토큰. 연결할 때 한 번 확인하므로 짧게 둔다.
export const SSE_TOKEN_EXPIRES_IN = '30s';

// 여러 탭이 같은 쿠키로 동시에 재발급을 요청하는 경우를 허용하는 시간
export const REFRESH_TOKEN_GRACE_MS = 10 * 1000;

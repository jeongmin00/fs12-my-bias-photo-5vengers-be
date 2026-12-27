// 실제 PostgreSQL이 필요하다. TEST_DATABASE_URL이 없으면 건너뛴다.
import { after, before, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import express from 'express';
import cookieParser from 'cookie-parser';

const { TEST_DATABASE_URL } = process.env;

describe('인증', { skip: !TEST_DATABASE_URL }, () => {
  let prisma;
  let jwt;
  let server;
  let baseUrl;
  let user;

  const cookieOf = (res) =>
    res.headers.get('set-cookie')?.match(/refreshToken=([^;]+)/)?.[1] ?? null;

  const refresh = (token) =>
    fetch(`${baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { cookie: `refreshToken=${token}` },
    });

  const login = async () => {
    const { default: authService } = await import(
      '../src/services/authService.js'
    );
    return authService.oauthLogin(user);
  };

  // 교체된 지 20초가 지난 것으로 만든다
  const passGracePeriod = (token) =>
    prisma.refreshToken.update({
      where: { token },
      data: { rotatedAt: new Date(Date.now() - 20_000) },
    });

  before(async () => {
    process.env.DATABASE_URL = TEST_DATABASE_URL;
    process.env.JWT_ACCESS_SECRET = 'test-access';
    process.env.JWT_REFRESH_SECRET = 'test-refresh';
    process.env.GOOGLE_CLIENT_ID = 'test';
    process.env.GOOGLE_CLIENT_SECRET = 'test';
    process.env.GOOGLE_CALLBACK_URL = 'http://localhost/callback';

    ({ default: prisma } = await import('../src/config/prisma.js'));
    jwt = await import('../src/libs/jwt.js');
    const { default: authRouter } = await import('../src/routes/authRouter.js');
    const { default: notificationRouter } = await import(
      '../src/routes/notificationRouter.js'
    );
    const { errorHandler } = await import('../src/middlewares/errorHandler.js');

    const app = express();
    app.use(cookieParser());
    app.use('/api/auth', authRouter);
    app.use('/api/notifications', notificationRouter);
    app.use(errorHandler);
    await new Promise((resolve) => {
      server = app.listen(0, resolve);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  beforeEach(async () => {
    const id = randomUUID();
    user = await prisma.user.create({
      data: {
        email: `${id}@test.local`,
        nickname: id.slice(0, 18),
        provider: 'GOOGLE',
        providerId: id,
      },
    });
  });

  after(async () => {
    server?.closeAllConnections();
    server?.close();
    await prisma?.$disconnect();
  });

  describe('Refresh Token 재사용 탐지', () => {
    it('재발급하면 새 토큰으로 바뀌고, 새 토큰으로 다시 재발급할 수 있다', async () => {
      const { refreshToken } = await login();

      const first = await refresh(refreshToken);
      assert.equal(first.status, 200);
      const second = cookieOf(first);
      assert.notEqual(second, refreshToken);

      assert.equal((await refresh(second)).status, 200);
    });

    it('교체된 토큰이 나중에 다시 오면 새 토큰까지 모두 무효로 한다', async () => {
      const { refreshToken: stolen } = await login();
      const latest = cookieOf(await refresh(stolen));
      await passGracePeriod(stolen);

      const reused = await refresh(stolen);
      assert.equal(reused.status, 401);
      assert.equal((await reused.json()).code, 'INVALID_TOKEN');

      assert.equal((await refresh(latest)).status, 401);
      assert.equal(
        await prisma.refreshToken.count({ where: { userId: user.id } }),
        0,
      );
    });

    it('여러 탭이 동시에 요청하면 모두 성공하고 새 토큰은 하나만 만든다', async () => {
      const { refreshToken } = await login();

      const responses = await Promise.all(
        Array.from({ length: 20 }, () => refresh(refreshToken)),
      );

      assert.ok(responses.every((res) => res.status === 200));
      assert.equal(responses.filter(cookieOf).length, 1);
      assert.equal(
        await prisma.refreshToken.count({
          where: { userId: user.id, rotatedAt: null },
        }),
        1,
      );
    });

    it('다른 기기에서 로그인해 끊긴 토큰은 재사용으로 보지 않는다', async () => {
      const { refreshToken: oldDevice } = await login();
      const { refreshToken: newDevice } = await login();

      assert.equal((await refresh(oldDevice)).status, 401);
      assert.equal((await refresh(newDevice)).status, 200);
    });

    it('로그아웃하면 방금 교체된 토큰으로도 재발급할 수 없다', async () => {
      const { refreshToken: previous } = await login();
      const latest = cookieOf(await refresh(previous));

      await fetch(`${baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { cookie: `refreshToken=${latest}` },
      });

      assert.equal((await refresh(previous)).status, 401);
      assert.equal((await refresh(latest)).status, 401);
    });
  });

  describe('SSE 전용 토큰', () => {
    const openStream = async (token) => {
      const controller = new AbortController();
      const res = await fetch(
        `${baseUrl}/api/notifications/stream?token=${token}`,
        { signal: controller.signal },
      );
      return { res, close: () => controller.abort() };
    };

    const issue = async () => {
      const res = await fetch(`${baseUrl}/api/notifications/stream-token`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${jwt.signAccessToken({ userId: user.id })}`,
        },
      });
      return (await res.json()).data.streamToken;
    };

    it('발급받은 토큰으로 연결하면 connected 이벤트를 받는다', async () => {
      const { res, close } = await openStream(await issue());
      assert.equal(res.status, 200);

      const { value } = await res.body.getReader().read();
      assert.match(new TextDecoder().decode(value), /event: connected/);
      close();
    });

    it('Access Token을 주소에 붙이면 거절한다', async () => {
      const { res, close } = await openStream(
        jwt.signAccessToken({ userId: user.id }),
      );
      assert.equal(res.status, 401);
      close();
    });

    it('SSE 토큰으로 다른 API를 호출할 수 없다', async () => {
      const res = await fetch(`${baseUrl}/api/notifications/unread-count`, {
        headers: { authorization: `Bearer ${await issue()}` },
      });
      assert.equal(res.status, 401);
    });

    it('로그인하지 않으면 SSE 토큰을 받을 수 없다', async () => {
      const res = await fetch(`${baseUrl}/api/notifications/stream-token`, {
        method: 'POST',
      });
      assert.equal(res.status, 401);
    });
  });
});

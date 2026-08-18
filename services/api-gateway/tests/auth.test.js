const { parseCookies, sessionCookieOptions, socketSessionToken } = require("../lib/auth");

describe("browser session security", () => {
  test("parses encoded cookie values without treating attributes as data", () => {
    expect(parseCookies("sentinel_token=a%2Eb%2Ec; theme=dark")).toEqual({
      sentinel_token: "a.b.c",
      theme: "dark",
    });
  });

  test("prefers the HttpOnly session cookie for Socket.IO authentication", () => {
    const socket = {
      handshake: {
        headers: { cookie: "sentinel_token=cookie-token" },
        auth: { token: "legacy-token" },
      },
    };
    expect(socketSessionToken(socket)).toBe("cookie-token");
  });

  test("never reads a token from the Socket.IO query string", () => {
    const socket = { handshake: { headers: {}, auth: {}, query: { token: "leaked" } } };
    expect(socketSessionToken(socket)).toBeNull();
  });

  test("production cookies are HttpOnly, Secure, and cross-site compatible", () => {
    expect(sessionCookieOptions(true)).toMatchObject({
      httpOnly: true,
      secure: true,
      sameSite: "none",
    });
  });
});

"use strict";

function parseCookies(header = "") {
  return header.split(";").reduce((cookies, pair) => {
    const separator = pair.indexOf("=");
    if (separator < 0) return cookies;
    const key = pair.slice(0, separator).trim();
    if (!key) return cookies;
    const value = pair.slice(separator + 1).trim();
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
    return cookies;
  }, {});
}

function socketSessionToken(socket) {
  const cookies = parseCookies(socket.handshake?.headers?.cookie || "");
  return cookies.sentinel_token || socket.handshake?.auth?.token || null;
}

function sessionCookieOptions(isProduction) {
  return {
    httpOnly: true,
    secure: isProduction,
    maxAge: 24 * 60 * 60 * 1000,
    sameSite: isProduction ? "none" : "lax",
    path: "/",
  };
}

module.exports = { parseCookies, sessionCookieOptions, socketSessionToken };

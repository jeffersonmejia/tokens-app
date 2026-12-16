/**
 * Session Middleware Configuration (Scaffold)
 * Configures express-session with secure cookie attributes.
 */

const session = require('express-session');

function createSessionMiddleware() {
  const isProd = process.env.NODE_ENV === 'production';

  return session({
    name: 'tokens_app.sid',
    secret: process.env.SESSION_SECRET || 'dev-placeholder-change-in-env',
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: isProd,
      sameSite: 'lax',
      maxAge: 1000 * 60 * 60, // 1 hour
    },
  });
}

module.exports = {
  createSessionMiddleware,
};

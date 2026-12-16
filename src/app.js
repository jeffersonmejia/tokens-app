const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const passport = require('passport');

const publicNodesRoutes = require('./modules/nodes/nodes.routes');
const { createSessionMiddleware } = require('./auth/middleware/session.middleware');
const { registerAuthProviders } = require('./auth/providers');
const authRoutes = require('./auth/routes/auth.routes');
const protectedApiRoutes = require('./auth/routes/api.routes');

function createApp() {
  const app = express();

  // Security headers with CSP relaxed slightly for external OAuth avatars (Google/GitHub/Auth0)
  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:', 'https:'],
          connectSrc: ["'self'", 'https:'],
        },
      },
    })
  );

  app.use(
    cors({
      origin: process.env.APP_BASE_URL || 'http://localhost:3000',
      credentials: true,
    })
  );

  if (process.env.NODE_ENV !== 'test') {
    app.use(morgan('dev'));
  }

  app.use(express.json({ limit: '100kb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(cookieParser());

  // Rate limiting on auth endpoints to mitigate credential stuffing and token brute-forcing
  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests', message: 'Rate limit exceeded. Please retry later.' },
  });

  // Session & Passport middleware
  app.use(createSessionMiddleware());
  passport.serializeUser((user, done) => done(null, user));
  passport.deserializeUser((user, done) => done(null, user));
  registerAuthProviders(passport);

  app.use(passport.initialize());
  app.use(passport.session());

  // Static dashboard frontend
  app.use(express.static(path.join(__dirname, '..', 'public')));

  // Baseline distributed business module routes (preserved intact)
  app.use('/api/public', publicNodesRoutes);

  // Authentication & Token Security routes
  app.use('/auth', authLimiter, authRoutes);
  app.use('/api', protectedApiRoutes);

  // Centralized error handler (including express-oauth2-jwt-bearer errors)
  app.use((err, req, res, next) => {
    const status = err.status || err.statusCode || 500;
    const errorCode = err.code || (status === 401 ? 'unauthorized' : status === 403 ? 'forbidden' : 'internal_error');
    const message =
      status >= 500 && process.env.NODE_ENV === 'production'
        ? 'Internal server error'
        : err.message || 'An unexpected error occurred';

    res.status(status).json({
      error: errorCode,
      message,
      statusCode: status,
    });
  });

  return app;
}

module.exports = {
  createApp,
};

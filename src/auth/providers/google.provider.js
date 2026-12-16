/**
 * Google OAuth 2.0 + OpenID Connect Provider
 * Authenticates users via Google, retrieves OIDC profile claims (name, email, picture),
 * and normalizes the session identity object without exposing raw provider secrets.
 */

const { Strategy: GoogleStrategy } = require('passport-google-oauth20');

function registerGoogleStrategy(passport) {
  const clientID = process.env.GOOGLE_CLIENT_ID;
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const callbackURL = process.env.GOOGLE_CALLBACK_URL || 'http://localhost:3000/auth/google/callback';

  if (!clientID || !clientSecret || clientID.includes('your-google')) {
    console.warn('[auth:google] GOOGLE_CLIENT_ID/SECRET not configured; Google OAuth strategy skipped.');
    return;
  }

  passport.use(
    new GoogleStrategy(
      {
        clientID,
        clientSecret,
        callbackURL,
        scope: ['openid', 'profile', 'email'],
      },
      (accessToken, refreshToken, params, profile, done) => {
        try {
          const primaryEmail =
            (profile.emails && profile.emails[0] && profile.emails[0].value) ||
            (profile._json && profile._json.email) ||
            null;

          const profilePicture =
            (profile.photos && profile.photos[0] && profile.photos[0].value) ||
            (profile._json && profile._json.picture) ||
            null;

          const normalizedUser = {
            id: `google|${profile.id}`,
            provider: 'google',
            protocol: 'OAuth 2.0 + OpenID Connect',
            name: profile.displayName || (profile._json && profile._json.name) || 'Google User',
            email: primaryEmail,
            emailVerified: Boolean(profile._json && profile._json.email_verified),
            picture: profilePicture,
            role: 'viewer',
            permissions: ['read:nodes'],
            hasIdToken: Boolean(params && params.id_token),
            authenticatedAt: new Date().toISOString(),
          };

          return done(null, normalizedUser);
        } catch (err) {
          return done(err);
        }
      }
    )
  );
}

module.exports = registerGoogleStrategy;

/**
 * Auth Providers Barrel Module
 * Registers Google OAuth 2.0/OIDC and GitHub OAuth Passport strategies.
 */

const registerGoogleStrategy = require('./google.provider');
const registerGithubStrategy = require('./github.provider');

function registerAuthProviders(passport) {
  registerGoogleStrategy(passport);
  registerGithubStrategy(passport);
}

module.exports = {
  registerAuthProviders,
};

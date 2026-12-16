/**
 * GitHub OAuth 2.0 Provider
 * Completes GitHub OAuth authorization, receives the OAuth access token,
 * and actively queries the GitHub REST API (/user and /user/emails) to retrieve
 * verified profile metadata.
 */

const { Strategy: GitHubStrategy } = require('passport-github2');

async function fetchGitHubProfileFromApi(accessToken) {
  const headers = {
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/vnd.github+json',
    'User-Agent': 'tokens-app-security-client',
  };

  const userRes = await fetch('https://api.github.com/user', { headers });
  if (!userRes.ok) {
    throw new Error(`GitHub API /user request failed with status ${userRes.status}`);
  }
  const apiUser = await userRes.json();

  let primaryEmail = apiUser.email || null;
  if (!primaryEmail) {
    const emailRes = await fetch('https://api.github.com/user/emails', { headers });
    if (emailRes.ok) {
      const emails = await emailRes.json();
      if (Array.isArray(emails)) {
        const verifiedPrimary = emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified) || emails[0];
        primaryEmail = verifiedPrimary ? verifiedPrimary.email : null;
      }
    }
  }

  return {
    id: apiUser.id,
    login: apiUser.login,
    name: apiUser.name || apiUser.login,
    email: primaryEmail,
    avatarUrl: apiUser.avatar_url,
    profileUrl: apiUser.html_url,
    publicRepos: apiUser.public_repos,
  };
}

function registerGithubStrategy(passport) {
  const clientID = process.env.GITHUB_CLIENT_ID;
  const clientSecret = process.env.GITHUB_CLIENT_SECRET;
  const callbackURL = process.env.GITHUB_CALLBACK_URL || 'http://localhost:3000/auth/github/callback';

  if (!clientID || !clientSecret || clientID.includes('your-github')) {
    console.warn('[auth:github] GITHUB_CLIENT_ID/SECRET not configured; GitHub OAuth strategy skipped.');
    return;
  }

  passport.use(
    new GitHubStrategy(
      {
        clientID,
        clientSecret,
        callbackURL,
        scope: ['read:user', 'user:email'],
      },
      async (accessToken, refreshToken, profile, done) => {
        try {
          // Explicitly fetch profile details via GitHub API using the obtained OAuth access token
          const githubApiProfile = await fetchGitHubProfileFromApi(accessToken);

          const normalizedUser = {
            id: `github|${githubApiProfile.id || profile.id}`,
            provider: 'github',
            protocol: 'OAuth 2.0 (GitHub REST API)',
            username: githubApiProfile.login || profile.username,
            name: githubApiProfile.name || profile.displayName || profile.username,
            email: githubApiProfile.email || null,
            picture: githubApiProfile.avatarUrl || (profile.photos && profile.photos[0] && profile.photos[0].value) || null,
            profileUrl: githubApiProfile.profileUrl || profile.profileUrl || null,
            publicRepos: githubApiProfile.publicRepos,
            role: 'viewer',
            permissions: ['read:nodes'],
            githubApiFetched: true,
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

module.exports = registerGithubStrategy;

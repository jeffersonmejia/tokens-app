/**
 * Token Blacklist / Revocation Service
 * Maintains an in-memory revocation set (jti -> exp timestamp) so logged-out
 * JWTs are strictly rejected on subsequent API requests even before natural expiry.
 */

const revokedTokens = new Map();

function revokeToken(jti, expSeconds) {
  if (!jti) return false;
  const expiresAtMs = expSeconds ? expSeconds * 1000 : Date.now() + 24 * 60 * 60 * 1000;
  revokedTokens.set(jti, expiresAtMs);
  pruneExpiredEntries();
  return true;
}

function isTokenRevoked(jti) {
  if (!jti) return false;
  pruneExpiredEntries();
  return revokedTokens.has(jti);
}

function pruneExpiredEntries() {
  const now = Date.now();
  for (const [jti, expiresAtMs] of revokedTokens.entries()) {
    if (expiresAtMs <= now) {
      revokedTokens.delete(jti);
    }
  }
}

function getRevokedCount() {
  pruneExpiredEntries();
  return revokedTokens.size;
}

module.exports = {
  revokeToken,
  isTokenRevoked,
  getRevokedCount,
};

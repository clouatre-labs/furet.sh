const config = {
  // Too short to be a credential; a false positive here would be noise.
  apiKeyHint: "short",
  // AWS prefix without the 16-character body.
  shortAwsPrefix: "AKIA12345",
  // Certificate, not a private key.
  certHeader: "-----BEGIN CERTIFICATE-----",
  // JWT header segment only, no three-part token.
  notAJwt: "eyJhbGciOiJIUzI1NiJ9",
  // Database URL without inline credentials.
  dbUrl: "postgres://localhost:5432/app",
};
module.exports = config;
const TOO_SHORT = "ghp_abc";

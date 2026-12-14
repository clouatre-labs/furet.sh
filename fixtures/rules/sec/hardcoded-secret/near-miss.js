const config = {
  // Too short to be a credential; a false positive here would be noise.
  apiKeyHint: "short",
};
module.exports = config;
const TOO_SHORT = "ghp_abc";

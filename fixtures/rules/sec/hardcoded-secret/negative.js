const config = {
  apiKey: process.env.API_KEY,
  awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID,
  dbUrl: process.env.DATABASE_URL,
  timeoutSeconds: 30,
};
module.exports = config;

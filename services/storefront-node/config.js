// Hard-coded secrets, on purpose: the code scanners should find every one.
// All of these are FAKE and work nowhere.
module.exports = {
  catalogURL: process.env.CATALOG_URL || 'http://127.0.0.1:8102',
  jwtSecret: 'storefront-jwt-secret-2026',
  aws: {
    accessKeyId: 'AKIAZ3MW7QK4UXH2LPTN',
    secretAccessKey: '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',
  },
  slackWebhook: 'https://hooks.slack.com/services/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',
  dbPassword: 'Sup3rS3cret!',
}

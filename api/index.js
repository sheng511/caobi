// Vercel serverless entry point.
// Vercel invokes this file for all requests (via vercel.json rewrite to /api).
// The Express app is exported from server.js (which only calls app.listen when run directly).
const app = require('../server');
module.exports = app;

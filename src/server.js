require('dotenv').config();
const { createApp } = require('./app');

const PORT = Number(process.env.PORT) || 3000;
const app = createApp();

app.listen(PORT, () => {
  console.log(`[tokens-app] Distributed cluster server listening on http://localhost:${PORT}`);
});

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const authRoutes = require('./routes/auth');
const fileRoutes = require('./routes/files');
const shareRoutes = require('./routes/share');
const auditRoutes = require('./routes/audit');
const riskScoreRoutes = require('./routes/riskScore');
const secureRoutes = require('./routes/secure');

const app = express();
const PORT = process.env.PORT || 5000;

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// Middleware
app.use(cors());
app.use(express.json());
// Serve uploads with no-cache headers (secure stream is preferred)
app.use('/uploads', (req, res, next) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.set('X-Content-Type-Options', 'nosniff');
  next();
}, express.static(uploadsDir));

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/files', fileRoutes);
app.use('/api/share', shareRoutes);
app.use('/api/audit', auditRoutes);
app.use('/api/risk-score', riskScoreRoutes);
app.use('/api/secure', secureRoutes);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', name: 'VaultShare API' });
});

app.listen(PORT, () => {
  console.log(`🔒 VaultShare API running on http://localhost:${PORT}`);
});

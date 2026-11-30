const express = require('express');
const router = express.Router();
const store = require('../models/store');
const { authMiddleware } = require('../middleware/auth');

/**
 * Helper to log screenshot attempts internally
 */
async function logScreenshotAttemptInternal(userId, shareToken, ip) {
    const link = store.shareLinks.find(l => l.token === shareToken);
    if (!link) return;

    link.screenshotAttempts = (link.screenshotAttempts || 0) + 1;
    link.revoked = true; // Zero tolerance

    store.auditLogs.push({
        id: store.auditLogs.length + 1,
        fileId: link.fileId,
        action: 'SCREENSHOT_REVOKE',
        performedBy: userId || link.recipientEmail || 'Unknown',
        ip: ip || 'Unknown',
        location: 'Detection System',
        timestamp: new Date().toISOString(),
        details: `🛡️ AUTO-REVOKE: Screenshot detected on "${link.fileName}". Session terminated instantly.`
    });
}

// POST /api/secure/:id/revoke
// The :id in this context is the share token
router.post('/:id/revoke', async (req, res) => {
    try {
        const shareToken = req.params.id;
        const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';

        // Use req.user if authenticated, otherwise mark as anonymous reporter
        const userId = req.user ? req.user.email : 'Recipient Detected';

        await logScreenshotAttemptInternal(userId, shareToken, ip);

        res.json({ revoked: true });
    } catch (err) {
        res.status(500).json({ error: 'Revocation failed' });
    }
});

module.exports = router;

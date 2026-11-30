const express = require('express');
const router = express.Router();
const store = require('../models/store');
const { authMiddleware } = require('../middleware/auth');

// GET /api/audit — all audit logs
router.get('/', authMiddleware, (req, res) => {
    // Return logs related to this user's files or performed by this user
    const userFileIds = store.files
        .filter((f) => f.uploadedBy === req.user.email)
        .map((f) => f.id);

    const logs = store.auditLogs.filter(
        (log) =>
            log.performedBy === req.user.email || userFileIds.includes(log.fileId)
    );

    // Sort newest first
    logs.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    res.json({ logs });
});

// GET /api/audit/:fileId — logs for a specific file
router.get('/:fileId', authMiddleware, (req, res) => {
    const file = store.files.find(
        (f) => f.id === req.params.fileId && f.uploadedBy === req.user.email
    );
    if (!file) {
        return res.status(404).json({ error: 'File not found.' });
    }

    const logs = store.auditLogs
        .filter((log) => log.fileId === req.params.fileId)
        .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    res.json({ logs, file });
});

// POST /api/audit/screenshot — log a screenshot attempt violation
router.post('/screenshot', (req, res) => {
    const { userId, documentId, violationType, ip, timestamp } = req.body;

    const log = {
        id: store.auditLogs.length + 1,
        fileId: documentId,
        action: 'SCREENSHOT_VIOLATION',
        performedBy: userId || 'anonymous',
        ip: ip || req.ip,
        location: 'Unknown',
        timestamp: timestamp || new Date().toISOString(),
        details: `🚨 ${violationType || 'Screenshot attempt'} detected. Access Revoked.`
    };

    store.auditLogs.push(log);
    res.json({ success: true, logId: log.id });
});

module.exports = router;

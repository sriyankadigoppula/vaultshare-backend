const express = require('express');
const router = express.Router();
const store = require('../models/store');
const { authMiddleware } = require('../middleware/auth');

// GET /api/risk-score — calculate security risk score
router.get('/', authMiddleware, (req, res) => {
    const userLinks = store.shareLinks.filter((l) => l.sharedBy === req.user.email);
    const userLogs = store.auditLogs.filter(
        (l) => l.performedBy === req.user.email ||
            userLinks.some((link) => link.fileId === l.fileId)
    );

    // Calculate risk factors
    let riskScore = 0;
    const riskFactors = [];

    // 1. Screenshot attempts (HIGH RISK)
    const screenshotAttempts = userLinks.reduce((sum, l) => sum + (l.screenshotAttempts || 0), 0);
    if (screenshotAttempts > 0) {
        riskScore += Math.min(screenshotAttempts * 12, 30);
        riskFactors.push({
            label: 'Screenshot Attempts',
            icon: '📵',
            count: screenshotAttempts,
            severity: screenshotAttempts >= 3 ? 'high' : 'medium',
            description: `${screenshotAttempts} screenshot capture attempt(s) detected`,
        });
    }

    // 2. Geo violations (HIGH RISK)
    const geoViolations = userLinks.reduce((sum, l) => sum + (l.geoViolations || 0), 0);
    if (geoViolations > 0) {
        riskScore += Math.min(geoViolations * 15, 30);
        riskFactors.push({
            label: 'Geo-Fence Violations',
            icon: '🌍',
            count: geoViolations,
            severity: 'high',
            description: `${geoViolations} access attempt(s) from restricted locations`,
        });
    }

    // 3. Device violations (HIGH RISK)
    const deviceViolations = userLinks.reduce((sum, l) => sum + (l.deviceViolations || 0), 0);
    if (deviceViolations > 0) {
        riskScore += Math.min(deviceViolations * 15, 30);
        riskFactors.push({
            label: 'Unauthorized Devices',
            icon: '💻',
            count: deviceViolations,
            severity: 'high',
            description: `${deviceViolations} access attempt(s) from unauthorized devices`,
        });
    }

    // 4. Invalid access codes (MEDIUM RISK)
    const invalidCodes = userLinks.reduce((sum, l) => sum + (l.invalidCodeAttempts || 0), 0);
    if (invalidCodes > 0) {
        riskScore += Math.min(invalidCodes * 8, 20);
        riskFactors.push({
            label: 'Invalid Access Codes',
            icon: '🔐',
            count: invalidCodes,
            severity: invalidCodes >= 3 ? 'high' : 'medium',
            description: `${invalidCodes} incorrect access code attempt(s)`,
        });
    }

    // 5. Unauthorized email attempts
    const unauthorizedLogs = userLogs.filter((l) => l.action === 'UNAUTHORIZED_ACCESS_ATTEMPT');
    if (unauthorizedLogs.length > 0) {
        riskScore += Math.min(unauthorizedLogs.length * 10, 25);
        riskFactors.push({
            label: 'Unauthorized Emails',
            icon: '🚨',
            count: unauthorizedLogs.length,
            severity: 'high',
            description: `${unauthorizedLogs.length} unauthorized email access attempt(s)`,
        });
    }

    // 6. Night-time access (LOW RISK)
    const nightAccess = userLogs.filter((l) => {
        const hour = new Date(l.timestamp).getHours();
        return l.action === 'FILE_VIEWED' && (hour < 6 || hour > 22);
    });
    if (nightAccess.length > 0) {
        riskScore += Math.min(nightAccess.length * 3, 10);
        riskFactors.push({
            label: 'After-Hours Access',
            icon: '🌙',
            count: nightAccess.length,
            severity: 'low',
            description: `${nightAccess.length} file access(es) during unusual hours (10PM-6AM)`,
        });
    }

    // 7. Multiple unique IPs (LOW RISK)
    const uniqueIPs = new Set(userLogs.filter((l) => l.action === 'FILE_VIEWED').map((l) => l.ip));
    if (uniqueIPs.size > 3) {
        riskScore += 5;
        riskFactors.push({
            label: 'Multiple IP Addresses',
            icon: '🌐',
            count: uniqueIPs.size,
            severity: 'low',
            description: `Files accessed from ${uniqueIPs.size} different IP addresses`,
        });
    }

    // Cap at 100
    riskScore = Math.min(riskScore, 100);

    // Determine risk level
    let riskLevel, riskColor;
    if (riskScore === 0) {
        riskLevel = 'SECURE';
        riskColor = '#22C55E';
    } else if (riskScore <= 25) {
        riskLevel = 'LOW';
        riskColor = '#22C55E';
    } else if (riskScore <= 50) {
        riskLevel = 'MEDIUM';
        riskColor = '#F59E0B';
    } else if (riskScore <= 75) {
        riskLevel = 'HIGH';
        riskColor = '#EF4444';
    } else {
        riskLevel = 'CRITICAL';
        riskColor = '#DC2626';
    }

    // Stats
    const stats = {
        totalFiles: store.files.filter((f) => f.uploadedBy === req.user.email).length,
        activeLinks: userLinks.filter((l) => !l.revoked && new Date(l.expiresAt) > new Date()).length,
        revokedLinks: userLinks.filter((l) => l.revoked).length,
        totalViews: userLinks.reduce((sum, l) => sum + l.currentViews, 0),
        screenshotAttempts,
        geoViolations,
        deviceViolations,
        invalidCodes,
    };

    res.json({
        riskScore,
        riskLevel,
        riskColor,
        riskFactors: riskFactors.sort((a, b) => {
            const sev = { high: 3, medium: 2, low: 1 };
            return (sev[b.severity] || 0) - (sev[a.severity] || 0);
        }),
        stats,
    });
});

module.exports = router;

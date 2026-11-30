const store = require('../models/store');

function detectSuspiciousAccess(req) {
    const warnings = [];
    const now = new Date();
    const hour = now.getHours();
    const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';
    const userEmail = req.query.email || req.body?.email || 'unknown';

    // Check 1: Access after midnight (00:00 - 05:00)
    if (hour >= 0 && hour < 5) {
        warnings.push({
            type: 'UNUSUAL_TIME',
            message: `Access at unusual hour (${hour}:00). Possible unauthorized access.`,
            severity: 'medium',
        });
    }

    // Check 2: Too many accesses in last hour (> 10)
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const recentAccess = store.auditLogs.filter(
        (log) =>
            log.performedBy === userEmail &&
            new Date(log.timestamp) > oneHourAgo &&
            log.action === 'FILE_VIEWED'
    );
    if (recentAccess.length > 10) {
        warnings.push({
            type: 'EXCESSIVE_ACCESS',
            message: `${recentAccess.length} file views in the last hour. Possible data exfiltration.`,
            severity: 'high',
        });
    }

    // Check 3: Multiple different IPs for same user
    const userIPs = [
        ...new Set(
            store.auditLogs
                .filter((log) => log.performedBy === userEmail)
                .map((log) => log.ip)
        ),
    ];
    if (userIPs.length > 0 && !userIPs.includes(ip)) {
        warnings.push({
            type: 'NEW_LOCATION',
            message: `Access from new IP address (${ip}). Previously seen: ${userIPs.join(', ')}`,
            severity: 'medium',
        });
    }

    return warnings;
}

module.exports = { detectSuspiciousAccess };

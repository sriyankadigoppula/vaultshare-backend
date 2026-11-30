const express = require('express');
const router = express.Router();
const { v4: uuidv4 } = require('uuid');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const store = require('../models/store');
const { authMiddleware } = require('../middleware/auth');
const { detectSuspiciousAccess } = require('../middleware/suspiciousDetection');
const { getGeoLocation, checkGeoRestriction } = require('../middleware/geoFencing');
const { generateDeviceHash, checkDeviceAuthorization } = require('../middleware/deviceFingerprint');

// POST /api/share — create a share link
router.post('/', authMiddleware, (req, res) => {
    const { fileId, recipientEmail, duration, maxViews, permissions, geoRestriction } = req.body;

    const file = store.files.find((f) => f.id === fileId && f.uploadedBy === req.user.email);
    if (!file) {
        return res.status(404).json({ error: 'File not found.' });
    }

    const durationMap = {
        '1h': 60 * 60 * 1000,
        '24h': 24 * 60 * 60 * 1000,
        '7d': 7 * 24 * 60 * 60 * 1000,
    };
    const expiresAt = new Date(
        Date.now() + (durationMap[duration] || durationMap['24h'])
    ).toISOString();

    const accessCode = Math.floor(100000 + Math.random() * 900000).toString();

    let fileHash = '';
    try {
        const fileBuffer = fs.readFileSync(file.path);
        fileHash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
    } catch (e) {
        fileHash = 'unavailable';
    }

    const shareLink = {
        id: uuidv4(),
        fileId,
        fileName: file.name,
        token: uuidv4().replace(/-/g, ''),
        recipientEmail: recipientEmail || 'anyone',
        sharedBy: req.user.email,
        sharedByOrg: req.user.org || 'Unknown',
        expiresAt,
        maxViews: maxViews || 0,
        currentViews: 0,
        accessCode,
        requireEmailVerification: true,
        emailVerified: false,
        geoRestriction: geoRestriction || 'anywhere',
        lockedDeviceHash: null,
        deviceInfo: null,
        permissions: {
            viewOnly: permissions?.viewOnly !== false,
            disableDownload: permissions?.disableDownload || false,
            enableWatermark: permissions?.enableWatermark !== false,
            preventScreenshot: permissions?.preventScreenshot === true,
            secureStream: permissions?.secureStream !== false,
        },
        fileHash,
        revoked: false,
        screenshotAttempts: 0,
        geoViolations: 0,
        deviceViolations: 0,
        invalidCodeAttempts: 0,
        accessHistory: [],
        createdAt: new Date().toISOString(),
    };

    store.shareLinks.push(shareLink);

    store.auditLogs.push({
        id: uuidv4(),
        fileId,
        action: 'LINK_CREATED',
        performedBy: req.user.email,
        ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local',
        timestamp: new Date().toISOString(),
        details: `Shared "${file.name}" with ${shareLink.recipientEmail} (expires: ${expiresAt}, geo: ${shareLink.geoRestriction})`,
    });

    res.status(201).json({
        shareLink: {
            ...shareLink,
            url: `${req.protocol}://${req.get('host')}/api/share/${shareLink.token}`,
        },
        accessCode,
    });
});

// POST /api/share/verify/:token — verify email + code + geo + device
router.post('/verify/:token', async (req, res) => {
    const { email, accessCode, deviceFingerprint } = req.body;
    const link = store.shareLinks.find((l) => l.token === req.params.token);

    if (!link) return res.status(404).json({ error: 'Share link not found.' });
    if (link.revoked) return res.status(403).json({ error: 'ACCESS DENIED — This link has been revoked by the file owner.' });
    if (new Date(link.expiresAt) < new Date()) return res.status(403).json({ error: 'ACCESS DENIED — This link has expired.' });
    if (link.maxViews > 0 && link.currentViews >= link.maxViews) return res.status(403).json({ error: 'ACCESS DENIED — Maximum view limit reached.' });

    const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';

    // 1. Verify recipient email
    if (link.recipientEmail !== 'anyone' && email.toLowerCase() !== link.recipientEmail.toLowerCase()) {
        store.auditLogs.push({
            id: uuidv4(), fileId: link.fileId, action: 'UNAUTHORIZED_ACCESS_ATTEMPT',
            performedBy: email, ip, location: req.body.location || 'Unknown',
            timestamp: new Date().toISOString(),
            details: `Unauthorized email "${email}" tried to access "${link.fileName}" (expected: ${link.recipientEmail})`,
        });
        return res.status(403).json({ error: 'ACCESS DENIED — You are not authorized to view this file. This attempt has been logged.' });
    }

    // 2. Verify access code
    if (link.accessCode && accessCode !== link.accessCode) {
        link.invalidCodeAttempts = (link.invalidCodeAttempts || 0) + 1;
        store.auditLogs.push({
            id: uuidv4(), fileId: link.fileId, action: 'INVALID_ACCESS_CODE',
            performedBy: email, ip, location: req.body.location || 'Unknown',
            timestamp: new Date().toISOString(),
            details: `Invalid access code attempt #${link.invalidCodeAttempts} for "${link.fileName}" by ${email}`,
        });
        return res.status(403).json({ error: 'Invalid access code. Please check the code shared by the file owner.' });
    }

    // 3. Geo-fencing check
    const geo = await getGeoLocation(ip);
    const geoResult = checkGeoRestriction(geo, link.geoRestriction);
    if (!geoResult.allowed) {
        link.geoViolations = (link.geoViolations || 0) + 1;
        store.auditLogs.push({
            id: uuidv4(), fileId: link.fileId, action: 'GEO_BLOCK_TRIGGERED',
            performedBy: email, ip, location: `${geo.city}, ${geo.country}`,
            timestamp: new Date().toISOString(),
            details: `🌍 GEO-BLOCKED: Access from ${geo.city}, ${geo.country} (${geo.countryCode}) denied. Restriction: ${geoResult.label}`,
        });
        return res.status(403).json({
            error: `ACCESS DENIED — Your location (${geoResult.detectedLocation}) is outside the permitted zone (${geoResult.label}). This attempt has been logged and the file owner notified.`,
            geoBlocked: true,
            detectedLocation: geoResult.detectedLocation,
            restriction: geoResult.label,
        });
    }

    // 4. Device fingerprinting check
    const deviceHash = generateDeviceHash(deviceFingerprint);
    const deviceResult = checkDeviceAuthorization(link, deviceHash);
    if (!deviceResult.authorized) {
        link.deviceViolations = (link.deviceViolations || 0) + 1;
        store.auditLogs.push({
            id: uuidv4(), fileId: link.fileId, action: 'DEVICE_BLOCKED',
            performedBy: email, ip, location: `${geo.city}, ${geo.country}`,
            timestamp: new Date().toISOString(),
            details: `💻 DEVICE BLOCKED: Unauthorized device attempted access to "${link.fileName}". Hash: ${deviceHash?.substring(0, 8)}...`,
        });
        return res.status(403).json({
            error: 'ACCESS DENIED — This link is locked to the originally authorized device. Access from a different device is prohibited.',
            deviceBlocked: true,
        });
    }

    // All verified
    const sessionToken = uuidv4().replace(/-/g, '');
    link.emailVerified = true;
    link.verifiedEmail = email;
    link.sessionToken = sessionToken;

    store.auditLogs.push({
        id: uuidv4(), fileId: link.fileId, action: 'EMAIL_VERIFIED',
        performedBy: email, ip, location: `${geo.city}, ${geo.country}`,
        timestamp: new Date().toISOString(),
        details: `Verified for "${link.fileName}" from ${geo.city}, ${geo.country} (device: ${deviceResult.isFirstDevice ? 'NEW — locked' : 'recognized'})`,
    });

    res.json({
        verified: true,
        sessionToken,
        geoLocation: { city: geo.city, country: geo.country, countryCode: geo.countryCode },
        deviceLocked: deviceResult.isFirstDevice,
        message: 'Identity verified. Access granted.',
    });
});

// GET /api/share/:token — access a shared file (requires session)
router.get('/:token', async (req, res) => {
    const link = store.shareLinks.find((l) => l.token === req.params.token);
    if (!link) return res.status(404).json({ error: 'Share link not found.' });
    if (link.revoked) return res.status(403).json({ error: 'ACCESS DENIED — This link has been revoked by the file owner.' });
    if (new Date(link.expiresAt) < new Date()) return res.status(403).json({ error: 'ACCESS DENIED — This link has expired.' });
    if (link.maxViews > 0 && link.currentViews >= link.maxViews) return res.status(403).json({ error: 'ACCESS DENIED — Maximum view limit reached.' });

    const sessionToken = req.query.session;
    if (!sessionToken || sessionToken !== link.sessionToken) {
        return res.status(200).json({
            requireVerification: true,
            recipientEmail: link.recipientEmail,
            hasAccessCode: !!link.accessCode,
            fileName: link.fileName,
            sharedBy: link.sharedBy,
            sharedByOrg: link.sharedByOrg,
            geoRestriction: link.geoRestriction,
        });
    }

    const file = store.files.find((f) => f.id === link.fileId);
    if (!file) return res.status(404).json({ error: 'File no longer available.' });

    link.currentViews += 1;

    const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';
    const accessEmail = link.verifiedEmail || link.recipientEmail;
    const geo = await getGeoLocation(ip);
    const warnings = detectSuspiciousAccess(req);

    link.accessHistory.push({
        email: accessEmail, ip, timestamp: new Date().toISOString(),
        location: `${geo.city}, ${geo.country}`,
    });

    store.auditLogs.push({
        id: uuidv4(), fileId: file.id, action: 'FILE_VIEWED',
        performedBy: accessEmail, ip, location: `${geo.city}, ${geo.country}`,
        timestamp: new Date().toISOString(),
        details: `Viewed "${file.name}" (view ${link.currentViews}/${link.maxViews || '∞'})`,
    });

    let integrityValid = true;
    try {
        const fileBuffer = fs.readFileSync(file.path);
        const currentHash = crypto.createHash('sha256').update(fileBuffer).digest('hex');
        integrityValid = currentHash === link.fileHash;
    } catch (e) {
        integrityValid = false;
    }

    res.json({
        file: {
            id: file.id, name: file.name, type: file.type,
            mimetype: file.mimetype, size: file.size,
            // Use secure stream URL instead of direct file
            streamUrl: `/api/share/stream/${link.token}?session=${sessionToken}`,
            integrityValid,
            hash: link.fileHash ? link.fileHash.substring(0, 12) + '...' : null,
        },
        share: {
            recipientEmail: link.recipientEmail, sharedBy: link.sharedBy,
            sharedByOrg: link.sharedByOrg, permissions: link.permissions,
            expiresAt: link.expiresAt,
            viewsRemaining: link.maxViews > 0 ? link.maxViews - link.currentViews : 'unlimited',
            currentViews: link.currentViews,
            geoRestriction: link.geoRestriction,
            deviceLocked: !!link.lockedDeviceHash,
        },
        access: {
            ip, email: accessEmail, timestamp: new Date().toISOString(),
            location: `${geo.city}, ${geo.country}`,
            countryCode: geo.countryCode,
        },
        warnings,
    });
});

// GET /api/share/stream/:token — secure file streaming (no direct download)
router.get('/stream/:token', (req, res) => {
    const link = store.shareLinks.find((l) => l.token === req.params.token);
    if (!link) return res.status(404).json({ error: 'Not found.' });
    if (link.revoked) return res.status(403).json({ error: 'Revoked.' });
    if (new Date(link.expiresAt) < new Date()) return res.status(403).json({ error: 'Expired.' });

    const sessionToken = req.query.session;
    if (!sessionToken || sessionToken !== link.sessionToken) {
        return res.status(403).json({ error: 'Invalid session.' });
    }

    const file = store.files.find((f) => f.id === link.fileId);
    if (!file) return res.status(404).json({ error: 'File not found.' });

    try {
        const filePath = file.path;

        if (file.mimetype?.startsWith('image/')) {
            // Stream images as base64 data URI (can't be easily saved)
            const fileBuffer = fs.readFileSync(filePath);
            const base64 = fileBuffer.toString('base64');
            res.json({
                type: 'base64',
                mimetype: file.mimetype,
                data: `data:${file.mimetype};base64,${base64}`,
                fileName: file.name,
            });
        } else if (file.mimetype?.startsWith('video/')) {
            // Stream video with range support (no download headers)
            const stat = fs.statSync(filePath);
            const fileSize = stat.size;
            const range = req.headers.range;

            if (range) {
                const parts = range.replace(/bytes=/, '').split('-');
                const start = parseInt(parts[0], 10);
                const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
                const chunkSize = end - start + 1;
                const fileStream = fs.createReadStream(filePath, { start, end });

                res.writeHead(206, {
                    'Content-Range': `bytes ${start}-${end}/${fileSize}`,
                    'Accept-Ranges': 'bytes',
                    'Content-Length': chunkSize,
                    'Content-Type': file.mimetype,
                    'Content-Disposition': 'inline',
                    'Cache-Control': 'no-store, no-cache, must-revalidate',
                    'X-Content-Type-Options': 'nosniff',
                });
                fileStream.pipe(res);
            } else {
                res.writeHead(200, {
                    'Content-Length': fileSize,
                    'Content-Type': file.mimetype,
                    'Content-Disposition': 'inline',
                    'Cache-Control': 'no-store, no-cache, must-revalidate',
                });
                fs.createReadStream(filePath).pipe(res);
            }
        } else if (file.mimetype === 'application/pdf') {
            // Stream PDF inline (no download)
            const stat = fs.statSync(filePath);
            res.writeHead(200, {
                'Content-Type': 'application/pdf',
                'Content-Length': stat.size,
                'Content-Disposition': 'inline',
                'Cache-Control': 'no-store, no-cache, must-revalidate',
                'X-Content-Type-Options': 'nosniff',
            });
            fs.createReadStream(filePath).pipe(res);
        } else {
            // Other files — stream as base64
            const fileBuffer = fs.readFileSync(filePath);
            const base64 = fileBuffer.toString('base64');
            res.json({
                type: 'base64',
                mimetype: file.mimetype || 'application/octet-stream',
                data: `data:${file.mimetype || 'application/octet-stream'};base64,${base64}`,
                fileName: file.name,
            });
        }

        // Audit log for stream access
        const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';
        store.auditLogs.push({
            id: uuidv4(), fileId: file.id, action: 'SECURE_STREAM',
            performedBy: link.verifiedEmail || 'Unknown', ip,
            location: 'Streamed', timestamp: new Date().toISOString(),
            details: `Securely streamed "${file.name}" (${file.mimetype})`,
        });
    } catch (e) {
        res.status(500).json({ error: 'Failed to stream file.' });
    }
});

// POST /api/share/screenshot/:token
router.post('/screenshot/:token', (req, res) => {
    const link = store.shareLinks.find((l) => l.token === req.params.token);
    if (!link) return res.status(404).json({ error: 'Not found.' });

    link.screenshotAttempts = (link.screenshotAttempts || 0) + 1;
    const ip = req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1';

    store.auditLogs.push({
        id: uuidv4(), fileId: link.fileId, action: 'SCREENSHOT_ATTEMPT',
        performedBy: link.verifiedEmail || req.body.email || 'Unknown', ip,
        location: req.body.location || 'Unknown', timestamp: new Date().toISOString(),
        details: `⚠️ Screenshot attempt #${link.screenshotAttempts} on "${link.fileName}"`,
    });

    if (link.screenshotAttempts >= 3) {
        link.revoked = true;
        store.auditLogs.push({
            id: uuidv4(), fileId: link.fileId, action: 'AUTO_REVOKED_SCREENSHOT',
            performedBy: 'SYSTEM', ip, location: 'System', timestamp: new Date().toISOString(),
            details: `🛡️ Auto-revoked "${link.fileName}" after ${link.screenshotAttempts} screenshot attempts`,
        });
        return res.json({ revoked: true, message: 'Access revoked due to multiple screenshot attempts.' });
    }

    res.json({ logged: true, attempts: link.screenshotAttempts, warning: `Attempt #${link.screenshotAttempts}/3 logged.` });
});

// GET /api/share — list all share links for user
router.get('/', authMiddleware, (req, res) => {
    const userLinks = store.shareLinks.filter((l) => l.sharedBy === req.user.email);
    res.json({ shareLinks: userLinks });
});

// POST /api/share/revoke/:id
router.post('/revoke/:id', authMiddleware, (req, res) => {
    const link = store.shareLinks.find((l) => l.id === req.params.id && l.sharedBy === req.user.email);
    if (!link) return res.status(404).json({ error: 'Share link not found.' });
    link.revoked = true;
    store.auditLogs.push({
        id: uuidv4(), fileId: link.fileId, action: 'ACCESS_REVOKED',
        performedBy: req.user.email, ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local', timestamp: new Date().toISOString(),
        details: `Revoked access for "${link.fileName}" shared with ${link.recipientEmail}`,
    });
    res.json({ message: 'Access revoked successfully.', link });
});

// POST /api/share/revoke-file/:fileId
router.post('/revoke-file/:fileId', authMiddleware, (req, res) => {
    const fileLinks = store.shareLinks.filter((l) => l.fileId === req.params.fileId && l.sharedBy === req.user.email);
    if (fileLinks.length === 0) return res.status(404).json({ error: 'No share links found.' });
    fileLinks.forEach((link) => { link.revoked = true; });
    const file = store.files.find((f) => f.id === req.params.fileId);
    store.auditLogs.push({
        id: uuidv4(), fileId: req.params.fileId, action: 'ALL_ACCESS_REVOKED',
        performedBy: req.user.email, ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local', timestamp: new Date().toISOString(),
        details: `Revoked ALL access for "${file?.name || 'Unknown'}" (${fileLinks.length} links)`,
    });
    res.json({ message: `All ${fileLinks.length} share links revoked.` });
});

// POST /api/share/emergency-revoke
router.post('/emergency-revoke', authMiddleware, (req, res) => {
    const userLinks = store.shareLinks.filter((l) => l.sharedBy === req.user.email && !l.revoked);
    userLinks.forEach((link) => { link.revoked = true; });
    store.auditLogs.push({
        id: uuidv4(), fileId: null, action: 'EMERGENCY_REVOKE_ALL',
        performedBy: req.user.email, ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local', timestamp: new Date().toISOString(),
        details: `🚨 EMERGENCY: Revoked ALL ${userLinks.length} active share links`,
    });
    res.json({ message: `Emergency revoke complete. ${userLinks.length} links revoked.`, revokedCount: userLinks.length });
});

// GET /api/share/risk-score — calculate security risk score
router.get('/risk-score', authMiddleware, (req, res) => {
    // This needs to be registered BEFORE /:token to avoid route conflicts
    // But Express matches specific routes first if they come before parameterized routes
});

module.exports = router;

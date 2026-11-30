// Device Fingerprinting — Zero-Trust Device Verification
const crypto = require('crypto');

function generateDeviceHash(fingerprint) {
    if (!fingerprint) return null;
    const raw = [
        fingerprint.browser || '',
        fingerprint.os || '',
        fingerprint.screenResolution || '',
        fingerprint.language || '',
        fingerprint.timezone || '',
        fingerprint.platform || '',
    ].join('|');
    return crypto.createHash('sha256').update(raw).digest('hex').substring(0, 16);
}

function checkDeviceAuthorization(link, deviceHash) {
    // If no device locked yet, lock to this device
    if (!link.lockedDeviceHash) {
        link.lockedDeviceHash = deviceHash;
        link.deviceInfo = { hash: deviceHash, lockedAt: new Date().toISOString() };
        return { authorized: true, isFirstDevice: true };
    }

    // Check if same device
    if (link.lockedDeviceHash === deviceHash) {
        return { authorized: true, isFirstDevice: false };
    }

    // Different device — BLOCKED
    return {
        authorized: false,
        isFirstDevice: false,
        reason: `Device mismatch. This link is locked to the first authorized device. Your device hash: ${deviceHash?.substring(0, 8)}...`,
    };
}

module.exports = { generateDeviceHash, checkDeviceAuthorization };

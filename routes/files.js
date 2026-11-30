const express = require('express');
const router = express.Router();
const multer = require('multer');
const path = require('path');
const { v4: uuidv4 } = require('uuid');
const store = require('../models/store');
const { authMiddleware } = require('../middleware/auth');

// Configure multer
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, path.join(__dirname, '..', 'uploads'));
    },
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname);
        cb(null, `${uuidv4()}${ext}`);
    },
});

const upload = multer({
    storage,
    limits: { fileSize: 50 * 1024 * 1024 }, // 50MB
    fileFilter: (req, file, cb) => {
        const allowed = [
            'application/pdf',
            'image/jpeg',
            'image/png',
            'image/gif',
            'image/webp',
            'video/mp4',
            'video/webm',
            'application/msword',
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
            'text/plain',
        ];
        if (allowed.includes(file.mimetype)) {
            cb(null, true);
        } else {
            cb(new Error('File type not allowed'), false);
        }
    },
});

// POST /api/files/upload
router.post('/upload', authMiddleware, upload.single('file'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded.' });
    }

    const fileRecord = {
        id: uuidv4(),
        name: req.file.originalname,
        storedName: req.file.filename,
        type: getFileType(req.file.mimetype),
        mimetype: req.file.mimetype,
        size: req.file.size,
        path: req.file.path,
        uploadedBy: req.user.email,
        createdAt: new Date().toISOString(),
    };

    store.files.push(fileRecord);

    // Audit log
    store.auditLogs.push({
        id: uuidv4(),
        fileId: fileRecord.id,
        action: 'FILE_UPLOADED',
        performedBy: req.user.email,
        ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local',
        timestamp: new Date().toISOString(),
        details: `Uploaded: ${fileRecord.name}`,
    });

    res.status(201).json({ file: fileRecord });
});

// GET /api/files — list user's files
router.get('/', authMiddleware, (req, res) => {
    const userFiles = store.files.filter((f) => f.uploadedBy === req.user.email);
    res.json({ files: userFiles });
});

// DELETE /api/files/:id
router.delete('/:id', authMiddleware, (req, res) => {
    const idx = store.files.findIndex(
        (f) => f.id === req.params.id && f.uploadedBy === req.user.email
    );
    if (idx === -1) {
        return res.status(404).json({ error: 'File not found.' });
    }

    const file = store.files.splice(idx, 1)[0];

    // Revoke all share links for this file
    store.shareLinks.forEach((link) => {
        if (link.fileId === file.id) link.revoked = true;
    });

    store.auditLogs.push({
        id: uuidv4(),
        fileId: file.id,
        action: 'FILE_DELETED',
        performedBy: req.user.email,
        ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
        location: 'Local',
        timestamp: new Date().toISOString(),
        details: `Deleted: ${file.name}`,
    });

    res.json({ message: 'File deleted.' });
});

function getFileType(mimetype) {
    if (mimetype.startsWith('image/')) return 'Image';
    if (mimetype.startsWith('video/')) return 'Video';
    if (mimetype === 'application/pdf') return 'PDF';
    if (mimetype.includes('word') || mimetype === 'text/plain') return 'Document';
    return 'Other';
}

module.exports = router;

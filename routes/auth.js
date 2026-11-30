const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const store = require('../models/store');
const { JWT_SECRET } = require('../middleware/auth');

// POST /api/auth/register
router.post('/register', async (req, res) => {
    try {
        const { email, password, org } = req.body;
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required.' });
        }

        // Check if user exists
        const existing = store.users.find((u) => u.email === email);
        if (existing) {
            return res.status(400).json({ error: 'User already exists.' });
        }

        const salt = await bcrypt.genSalt(10);
        const hashed = await bcrypt.hash(password, salt);

        const user = {
            id: uuidv4(),
            email,
            password: hashed,
            org: org || 'Default Organization',
            createdAt: new Date().toISOString(),
        };

        store.users.push(user);

        const token = jwt.sign({ id: user.id, email: user.email, org: user.org }, JWT_SECRET, {
            expiresIn: '24h',
        });

        res.status(201).json({
            token,
            user: { id: user.id, email: user.email, org: user.org },
        });
    } catch (err) {
        res.status(500).json({ error: 'Server error.' });
    }
});

// POST /api/auth/login
router.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required.' });
        }

        const user = store.users.find((u) => u.email === email);
        if (!user) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
            return res.status(401).json({ error: 'Invalid credentials.' });
        }

        const token = jwt.sign({ id: user.id, email: user.email, org: user.org }, JWT_SECRET, {
            expiresIn: '24h',
        });

        // Log login
        store.auditLogs.push({
            id: uuidv4(),
            fileId: null,
            action: 'USER_LOGIN',
            performedBy: user.email,
            ip: req.headers['x-forwarded-for'] || req.connection?.remoteAddress || '127.0.0.1',
            location: 'Local',
            timestamp: new Date().toISOString(),
        });

        res.json({
            token,
            user: { id: user.id, email: user.email, org: user.org },
        });
    } catch (err) {
        res.status(500).json({ error: 'Server error.' });
    }
});

module.exports = router;

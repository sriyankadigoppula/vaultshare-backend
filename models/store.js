// In-memory data store for hackathon MVP
// No database needed — fast and simple

const store = {
    users: [],
    files: [],
    shareLinks: [],
    auditLogs: [],
};

// Seed a demo user
const bcrypt = require('bcryptjs');
const salt = bcrypt.genSaltSync(10);
store.users.push({
    id: 'user-001',
    email: 'admin@hospital.org',
    password: bcrypt.hashSync('password123', salt),
    org: 'City Hospital',
    createdAt: new Date().toISOString(),
});

module.exports = store;

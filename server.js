const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';

const DATA_DIR = process.env.YMAX_DATA_DIR || path.join(__dirname, 'data');
const DEVICES_FILE = path.join(DATA_DIR, 'devices.json');

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

function loadDevices() {
    if (!fs.existsSync(DEVICES_FILE)) {
        fs.writeFileSync(DEVICES_FILE, '[]', { mode: 0o600 });
    }

    const data = JSON.parse(fs.readFileSync(DEVICES_FILE, 'utf8'));

    if (!Array.isArray(data)) {
        throw new Error('Invalid devices.json format');
    }

    return data;
}

function saveDevices(devices) {
    const tempFile = DEVICES_FILE + '.' + crypto.randomUUID() + '.tmp';

    fs.writeFileSync(tempFile, JSON.stringify(devices, null, 2), {
        mode: 0o600
    });

    fs.renameSync(tempFile, DEVICES_FILE);
    fs.chmodSync(DEVICES_FILE, 0o600);
}

let devices = loadDevices();

app.use(express.json({ limit: '20kb' }));

require('./ymax-auth')(app);
require('./ymax-users')(app);

app.get('/api/health', (req, res) => {
    res.json({
        success: true,
        project: 'Y Max',
        server: 'online'
    });
});

function requireAdmin(req, res, next) {
    const header = req.headers.authorization || '';
    const token = header.replace(/^Bearer\s+/i, '');

    if (!token || !app.locals.ymaxAuthSessionValid ||
        !app.locals.ymaxAuthSessionValid(token)) {
        return res.status(401).json({
            success: false,
            message: 'غير مصرح'
        });
    }

    next();
}

app.get('/api/devices', requireAdmin, (req, res) => {
    res.json({
        success: true,
        devices
    });
});

app.post('/api/devices', requireAdmin, (req, res) => {
    const code = String(req.body.code || '').trim();

    if (!code || code.length > 100) {
        return res.status(400).json({
            success: false,
            message: 'كود الجهاز غير صالح'
        });
    }

    if (devices.some(device => device.code === code)) {
        return res.status(409).json({
            success: false,
            message: 'كود الجهاز موجود بالفعل'
        });
    }

    const device = {
        id: crypto.randomUUID(),
        code,
        active: true,
        createdAt: new Date().toISOString()
    };

    devices.push(device);
    saveDevices(devices);

    res.status(201).json({
        success: true,
        device
    });
});

app.patch('/api/devices/:id', requireAdmin, (req, res) => {
    const device = devices.find(item => item.id === req.params.id);

    if (!device) {
        return res.status(404).json({
            success: false,
            message: 'الجهاز غير موجود'
        });
    }

    if (typeof req.body.active !== 'boolean') {
        return res.status(400).json({
            success: false,
            message: 'حالة الجهاز غير صالحة'
        });
    }

    device.active = req.body.active;
    saveDevices(devices);

    res.json({
        success: true,
        device
    });
});

app.listen(PORT, HOST, () => {
    console.log('Y Max Server running on ' + HOST + ':' + PORT);
});

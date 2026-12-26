const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

module.exports = function attachYmaxUsers(app) {
  const DATA_DIR = process.env.YMAX_DATA_DIR || path.join(__dirname, 'data');
  const USERS_FILE = path.join(DATA_DIR, 'users.json');
  const ADMIN_ACCOUNT = path.join(DATA_DIR, 'account.json');

  function getAdminUsername() {
    return JSON.parse(fs.readFileSync(ADMIN_ACCOUNT, 'utf8')).username;
  }

  fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

  let users = [];
  const sessions = new Map();
  const attempts = new Map();

  function loadUsers() {
    try {
      const data = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
      users = Array.isArray(data) ? data : [];
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      users = [];
    }
  }

  function saveUsers() {
    const temp = USERS_FILE + '.tmp';
    fs.writeFileSync(temp, JSON.stringify(users, null, 2), { mode: 0o600 });
    fs.renameSync(temp, USERS_FILE);
    fs.chmodSync(USERS_FILE, 0o600);
  }

  function hashPassword(password, salt = crypto.randomBytes(16)) {
    return {
      salt: salt.toString('hex'),
      hash: crypto.scryptSync(password, salt, 64).toString('hex')
    };
  }

  function verifyPassword(password, user) {
    try {
      const salt = Buffer.from(user.salt, 'hex');
      const expected = Buffer.from(user.hash, 'hex');
      const actual = crypto.scryptSync(password, salt, 64);
      return expected.length === actual.length &&
        crypto.timingSafeEqual(expected, actual);
    } catch {
      return false;
    }
  }

  function adminAuth(req, res, next) {
    const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!token || !app.locals.ymaxAuthSessionValid?.(token)) {
      return res.status(401).json({ success: false, message: 'غير مصرح للأدمن' });
    }
    next();
  }

  function userAuth(req, res, next) {
    const token = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const session = sessions.get(token);

    if (!token || !session) {
      return res.status(401).json({ success: false, message: 'انتهت جلسة المستخدم' });
    }

    const user = users.find(item => item.id === session.userId);
    if (!user || !user.active) {
      sessions.delete(token);
      return res.status(403).json({ success: false, message: 'الحساب غير نشط' });
    }

    if (user.expiresAt && Date.now() >= Date.parse(user.expiresAt)) {
      sessions.delete(token);
      return res.status(403).json({ success: false, message: 'انتهت صلاحية الحساب' });
    }

    req.ymaxUser = user;
    next();
  }

  function publicUser(user) {
    return {
      id: user.id,
      username: user.username,
      active: user.active,
      durationDays: user.durationDays,
      firstLoginAt: user.firstLoginAt,
      expiresAt: user.expiresAt,
      createdAt: user.createdAt
    };
  }

  loadUsers();

  app.post('/api/ymax/user-login', (req, res) => {
    const ip = req.ip;
    const now = Date.now();
    const record = attempts.get(ip) || { count: 0, until: 0 };

    if (record.until > now) {
      return res.status(429).json({ success: false, message: 'محاولات كثيرة، حاول لاحقًا' });
    }

    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');

    const user = users.find(item => item.username.toLowerCase() === username.toLowerCase());

    if (!user || !password || password.length > 128 ||
        !user.active || !verifyPassword(password, user)) {
      record.count++;
      if (record.count >= 5) {
        record.count = 0;
        record.until = now + 60000;
      }
      attempts.set(ip, record);
      return res.status(401).json({ success: false, message: 'بيانات الدخول غير صحيحة أو الحساب غير نشط' });
    }

    if (user.expiresAt && now >= Date.parse(user.expiresAt)) {
      return res.status(403).json({ success: false, message: 'انتهت صلاحية الحساب' });
    }

    if (!user.firstLoginAt) {
      user.firstLoginAt = new Date(now).toISOString();
      user.expiresAt = new Date(now + user.durationDays * 86400000).toISOString();
      saveUsers();
    }

    attempts.delete(ip);

    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { userId: user.id });

    res.json({
      success: true,
      token,
      role: 'user',
      username: user.username,
      expiresAt: user.expiresAt
    });
  });

  app.get('/api/ymax/user-session', userAuth, (req, res) => {
    res.json({
      success: true,
      role: 'user',
      username: req.ymaxUser.username,
      expiresAt: req.ymaxUser.expiresAt
    });
  });

  app.get('/api/admin/users', adminAuth, (req, res) => {
    res.json({ success: true, users: users.map(publicUser) });
  });

  app.post('/api/admin/users', adminAuth, (req, res) => {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const durationDays = Number(req.body?.durationDays);

    if (!/^[a-zA-Z0-9_.-]{3,32}$/.test(username)) {
      return res.status(400).json({ success: false, message: 'اسم المستخدم يجب أن يكون من 3 إلى 32 حرفًا إنجليزيًا أو رقمًا' });
    }

    if (username.toLowerCase() === getAdminUsername().toLowerCase()) {
      return res.status(400).json({ success: false, message: 'اسم المستخدم محجوز للأدمن' });
    }

    if (users.some(item => item.username.toLowerCase() === username.toLowerCase())) {
      return res.status(409).json({ success: false, message: 'اسم المستخدم موجود بالفعل' });
    }

    if (password.length < 12 || password.length > 128) {
      return res.status(400).json({ success: false, message: 'كلمة المرور يجب أن تكون من 12 إلى 128 حرفًا' });
    }

    if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 3650) {
      return res.status(400).json({ success: false, message: 'مدة الحساب يجب أن تكون من يوم إلى 3650 يومًا' });
    }

    const credentials = hashPassword(password);
    const user = {
      id: crypto.randomUUID(),
      username,
      ...credentials,
      active: true,
      durationDays,
      firstLoginAt: null,
      expiresAt: null,
      createdAt: new Date().toISOString()
    };

    users.push(user);
    saveUsers();

    res.json({ success: true, user: publicUser(user) });
  });

  app.patch('/api/admin/users/:id', adminAuth, (req, res) => {
    const user = users.find(item => item.id === req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'المستخدم غير موجود' });

    if (typeof req.body?.active === 'boolean') {
      user.active = req.body.active;
      if (!user.active) {
        for (const [token, session] of sessions) {
          if (session.userId === user.id) sessions.delete(token);
        }
      }
    }

    if (req.body?.durationDays !== undefined) {
      const days = Number(req.body.durationDays);
      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({ success: false, message: 'المدة غير صالحة' });
      }
      user.durationDays = days;
      if (user.firstLoginAt) {
        user.expiresAt = new Date(Date.parse(user.firstLoginAt) + days * 86400000).toISOString();
      }
    }

    saveUsers();
    res.json({ success: true, user: publicUser(user) });
  });

  app.post('/api/admin/users/:id/password', adminAuth, (req, res) => {
    const user = users.find(item => item.id === req.params.id);
    if (!user) return res.status(404).json({ success: false, message: 'المستخدم غير موجود' });

    const password = String(req.body?.password || '');
    if (password.length < 12 || password.length > 128) {
      return res.status(400).json({ success: false, message: 'كلمة المرور يجب أن تكون من 12 إلى 128 حرفًا' });
    }

    Object.assign(user, hashPassword(password));
    for (const [token, session] of sessions) {
      if (session.userId === user.id) sessions.delete(token);
    }

    saveUsers();
    res.json({ success: true, message: 'تم تغيير كلمة المرور' });
  });

  app.delete('/api/admin/users/:id', adminAuth, (req, res) => {
    const index = users.findIndex(item => item.id === req.params.id);
    if (index === -1) return res.status(404).json({ success: false, message: 'المستخدم غير موجود' });

    const id = users[index].id;
    users.splice(index, 1);

    for (const [token, session] of sessions) {
      if (session.userId === id) sessions.delete(token);
    }

    saveUsers();
    res.json({ success: true, message: 'تم حذف الحساب' });
  });

  app.locals.ymaxUserSessionValid = token => sessions.has(token);
  console.log('Y Max user-account routes loaded.');
};0


const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

module.exports = function attachYmaxAuth(app) {
  const DATA_DIR = process.env.YMAX_DATA_DIR || path.join(__dirname, 'data');
  const ACCOUNT = path.join(DATA_DIR, 'account.json');

  const sessions = new Map();
  const attempts = new Map();

  function readAccount() {
    return JSON.parse(fs.readFileSync(ACCOUNT, 'utf8'));
  }

  function saveAccount(account) {
    const temp = ACCOUNT + '.tmp';
    fs.writeFileSync(temp, JSON.stringify(account, null, 2), {
      mode: 0o600
    });
    fs.renameSync(temp, ACCOUNT);
  }

  function verify(password, account) {
    const salt = Buffer.from(account.salt, 'hex');
    const expected = Buffer.from(account.hash, 'hex');
    const actual = crypto.scryptSync(password, salt, 64);

    return expected.length === actual.length &&
      crypto.timingSafeEqual(expected, actual);
  }

  function auth(req, res, next) {
    const token = (req.headers.authorization || '')
      .replace(/^Bearer\s+/i, '');

    if (!token || !sessions.has(token)) {
      return res.status(401).json({
        success: false,
        message: 'انتهت جلسة تسجيل الدخول'
      });
    }

    next();
  }

  app.get('/api/ymax/status', (req, res) => {
    const configured = fs.existsSync(ACCOUNT);
    let username = null;

    if (configured) {
      try {
        username = readAccount().username;
      } catch {
        return res.status(500).json({
          success: false,
          message: 'تعذر قراءة بيانات الحساب'
        });
      }
    }

    res.json({ success: true, username, configured });
  });

  app.post('/api/ymax/login', (req, res) => {
    const ip = req.ip;
    const now = Date.now();
    const record = attempts.get(ip) || { count: 0, until: 0 };

    if (record.until > now) {
      return res.status(429).json({
        success: false,
        message: 'محاولات كثيرة، حاول لاحقًا'
      });
    }

    const username = String(req.body?.username || '');
    const password = String(req.body?.password || '');

    let account;

    try {
      account = readAccount();
    } catch {
      return res.status(503).json({
        success: false,
        message: 'حساب Y Max غير جاهز'
      });
    }

    if (username !== account.username ||
        password.length > 128 ||
        !password) {
      return res.status(401).json({
        success: false,
        message: 'بيانات الدخول غير صحيحة'
      });
    }

    if (!verify(password, account)) {
      record.count++;
      if (record.count >= 5) {
        record.count = 0;
        record.until = now + 60000;
      }
      attempts.set(ip, record);

      return res.status(401).json({
        success: false,
        message: 'بيانات الدخول غير صحيحة'
      });
    }

    attempts.delete(ip);

    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, true);

    res.json({
      success: true,
      token,
      role: 'admin',
      username: account.username
    });
  });

  app.get('/api/ymax/session', auth, (req, res) => {
    res.json({
      success: true,
      username: readAccount().username
    });
  });

  app.post('/api/ymax/change-password', auth, (req, res) => {
    const current = String(req.body?.currentPassword || '');
    const next = String(req.body?.newPassword || '');

    if (next.length < 12 || next.length > 128) {
      return res.status(400).json({
        success: false,
        message: 'الباسورد الجديد يجب أن يكون من 12 إلى 128 حرفًا'
      });
    }

    let account;

    try {
      account = readAccount();
    } catch {
      return res.status(500).json({
        success: false,
        message: 'تعذر قراءة الحساب'
      });
    }

    if (!verify(current, account)) {
      return res.status(401).json({
        success: false,
        message: 'الباسورد الحالي غير صحيح'
      });
    }

    const salt = crypto.randomBytes(16);
    const hash = crypto.scryptSync(next, salt, 64);

    account.salt = salt.toString('hex');
    account.hash = hash.toString('hex');

    try {
      saveAccount(account);
    } catch {
      return res.status(500).json({
        success: false,
        message: 'تعذر حفظ الباسورد الجديد'
      });
    }

    sessions.clear();

    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, true);

    res.json({
      success: true,
      message: 'تم تغيير الباسورد بنجاح',
      token
    });
  });

  app.locals.ymaxAuthSessionValid = token => sessions.has(token);

  console.log('Y Max authentication routes loaded.');
};

import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_LOGIN_FAILURES = 5;
const LOGIN_WINDOW_MS = 5 * 60 * 1000;
const LOCKOUT_DURATION_MS = 60 * 1000;
const REGISTER_WINDOW_MS = 15 * 60 * 1000;
const MAX_REGISTRATIONS_PER_IP = 10;

// Ephemeral fallback when SESSION_SECRET is not provided in environment
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

interface UserRecord {
  id: string;
  name: string;
  email: string;
  passwordHash: string;
  createdAt: string;
  createdIp: string;
}

interface AuditEvent {
  id: string;
  type: 'register' | 'login_success' | 'login_failed' | 'rate_limited' | 'logout';
  label: string;
  ip: string;
  userAgentSummary: string;
  timestamp: string;
}

interface ActiveSession {
  jti: string;
  userId: string;
  loginIp: string;
  issuedAt: number;
  expiresAt: number;
}

interface TokenPayload {
  sub: string;
  jti: string;
  email: string;
  name: string;
  loginIp: string;
  iat: number;
  exp: number;
}

interface RateLimitEntry {
  count: number;
  firstAttemptAt: number;
  lockedUntil: number;
}

interface AuthenticatedRequest extends Request {
  auth?: {
    user: UserRecord;
    payload: TokenPayload;
  };
}

const usersByEmail = new Map<string, UserRecord>();
const usersById = new Map<string, UserRecord>();
const activeSessions = new Map<string, ActiveSession>();
const auditLogsByUserId = new Map<string, AuditEvent[]>();
const loginRateLimits = new Map<string, RateLimitEntry>();
const registerRateLimits = new Map<string, RateLimitEntry>();

function normalizeIp(rawIp: string | undefined | null): string {
  if (!rawIp || typeof rawIp !== 'string') {
    return '';
  }
  let cleaned = rawIp.trim();
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice(7);
  }
  if (cleaned.startsWith('[') && cleaned.includes(']')) {
    cleaned = cleaned.slice(1, cleaned.indexOf(']'));
  }
  return net.isIP(cleaned) ? cleaned : '';
}

function isPrivateOrLoopbackIp(ip: string): boolean {
  if (!ip) return true;
  if (ip === '::1' || ip === '127.0.0.1' || ip.startsWith('127.')) return true;
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)) return true;
  if (ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd') || ip.toLowerCase().startsWith('fe80:')) {
    return true;
  }
  return false;
}

function summarizeUserAgent(uaHeader: string | undefined): string {
  if (!uaHeader || typeof uaHeader !== 'string') {
    return 'متصفح غير معروف';
  }
  const ua = uaHeader.slice(0, 300);
  let browser = 'متصفح آخر';
  if (ua.includes('Edg/')) browser = 'Microsoft Edge';
  else if (ua.includes('OPR/') || ua.includes('Opera')) browser = 'Opera';
  else if (ua.includes('Chrome/') && !ua.includes('Edg/')) browser = 'Google Chrome';
  else if (ua.includes('Firefox/')) browser = 'Mozilla Firefox';
  else if (ua.includes('Safari/') && !ua.includes('Chrome/')) browser = 'Apple Safari';

  let os = 'نظام غير محدد';
  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Mac OS X') || ua.includes('Macintosh')) os = 'macOS';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
  else if (ua.includes('Linux')) os = 'Linux';

  return `${browser} · ${os}`;
}

function extractClientIpInfo(req: Request) {
  const rawXff = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : '';
  const proxyChain = rawXff
    .split(',')
    .map((part) => normalizeIp(part))
    .filter((ip) => ip.length > 0);

  const cfIp = normalizeIp(typeof req.headers['cf-connecting-ip'] === 'string' ? req.headers['cf-connecting-ip'] : '');
  const realIp = normalizeIp(typeof req.headers['x-real-ip'] === 'string' ? req.headers['x-real-ip'] : '');
  const expressIp = normalizeIp(req.ip);
  const socketIp = normalizeIp(req.socket?.remoteAddress);

  const resolvedIp = cfIp || proxyChain[0] || realIp || expressIp || socketIp || '127.0.0.1';
  const ipVersionNum = net.isIP(resolvedIp);
  const version = ipVersionNum === 4 ? 'IPv4' : ipVersionNum === 6 ? 'IPv6' : 'غير معروف';
  const protoHeader = typeof req.headers['x-forwarded-proto'] === 'string' ? req.headers['x-forwarded-proto'].split(',')[0].trim() : '';

  return {
    ip: resolvedIp,
    version,
    isPrivateOrLoopback: isPrivateOrLoopbackIp(resolvedIp),
    proxyChain,
    socketIp: socketIp || 'غير متوفر',
    headersDetected: {
      xForwardedFor: proxyChain.length > 0,
      xRealIp: realIp.length > 0,
      cfConnectingIp: cfIp.length > 0,
    },
    protocol: (protoHeader === 'https' || req.secure) ? 'HTTPS' : 'HTTP',
    userAgentSummary: summarizeUserAgent(req.headers['user-agent']),
    checkedAt: new Date().toISOString(),
  };
}

function scryptAsync(password: string, salt: string): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, salt);
  return `${salt}:${derived.toString('hex')}`;
}

async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derived = await scryptAsync(password, salt);
  if (keyBuf.length !== derived.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function signToken(payload: TokenPayload): string {
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto.createHmac('sha256', SESSION_SECRET).update(encodedPayload).digest('base64url');
  return `${encodedPayload}.${signature}`;
}

function verifyToken(token: string): TokenPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, providedSig] = parts;
  if (!encodedPayload || !providedSig) return null;

  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encodedPayload).digest('base64url');
  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) return null;

  try {
    const decoded = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as TokenPayload;
    if (!decoded || typeof decoded.sub !== 'string' || typeof decoded.jti !== 'string') {
      return null;
    }
    if (typeof decoded.exp !== 'number' || decoded.exp <= Date.now()) {
      activeSessions.delete(decoded.jti);
      return null;
    }
    if (!activeSessions.has(decoded.jti)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function recordAuditEvent(
  userId: string,
  type: AuditEvent['type'],
  label: string,
  ip: string,
  userAgentSummary: string,
) {
  const existing = auditLogsByUserId.get(userId) || [];
  const next: AuditEvent[] = [
    {
      id: crypto.randomUUID(),
      type,
      label,
      ip,
      userAgentSummary,
      timestamp: new Date().toISOString(),
    },
    ...existing,
  ].slice(0, 15);
  auditLogsByUserId.set(userId, next);
}

function getRateLimitState(map: Map<string, RateLimitEntry>, key: string, windowMs: number) {
  const now = Date.now();
  const entry = map.get(key);
  if (!entry) {
    return { isLocked: false, retryAfterSeconds: 0, count: 0 };
  }
  if (entry.lockedUntil > now) {
    return {
      isLocked: true,
      retryAfterSeconds: Math.ceil((entry.lockedUntil - now) / 1000),
      count: entry.count,
    };
  }
  if (now - entry.firstAttemptAt > windowMs) {
    map.delete(key);
    return { isLocked: false, retryAfterSeconds: 0, count: 0 };
  }
  return { isLocked: false, retryAfterSeconds: 0, count: entry.count };
}

function registerRateLimitHit(
  map: Map<string, RateLimitEntry>,
  key: string,
  windowMs: number,
  maxAttempts: number,
  lockDurationMs: number,
) {
  const now = Date.now();
  const existing = map.get(key);
  if (!existing || now - existing.firstAttemptAt > windowMs) {
    const next: RateLimitEntry = {
      count: 1,
      firstAttemptAt: now,
      lockedUntil: maxAttempts <= 1 ? now + lockDurationMs : 0,
    };
    map.set(key, next);
    return next;
  }
  existing.count += 1;
  if (existing.count >= maxAttempts) {
    existing.lockedUntil = now + lockDurationMs;
  }
  map.set(key, existing);
  return existing;
}

function validateEmailInput(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.length < 5 || trimmed.length > 254) return null;
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
  return emailRegex.test(trimmed) ? trimmed : null;
}

function validatePasswordStrength(raw: unknown): { valid: boolean; reason?: string } {
  if (typeof raw !== 'string') {
    return { valid: false, reason: 'كلمة المرور مطلوبة.' };
  }
  if (raw.length < 8 || raw.length > 128) {
    return { valid: false, reason: 'يجب أن تتكون كلمة المرور من 8 إلى 128 حرفاً.' };
  }
  if (!/[A-Z]/.test(raw)) {
    return { valid: false, reason: 'يجب أن تحتوي كلمة المرور على حرف كبير واحد على الأقل (A-Z).' };
  }
  if (!/[a-z]/.test(raw)) {
    return { valid: false, reason: 'يجب أن تحتوي كلمة المرور على حرف صغير واحد على الأقل (a-z).' };
  }
  if (!/[0-9]/.test(raw)) {
    return { valid: false, reason: 'يجب أن تحتوي كلمة المرور على رقم واحد على الأقل (0-9).' };
  }
  if (!/[^A-Za-z0-9]/.test(raw)) {
    return { valid: false, reason: 'يجب أن تحتوي كلمة المرور على رمز خاص واحد على الأقل (مثل !@#$).' };
  }
  return { valid: true };
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'جلسة غير مصرح بها. يرجى تسجيل الدخول أولاً.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'انتهت صلاحية الجلسة أو تم إلغاؤها. يرجى تسجيل الدخول مجدداً.' });
    return;
  }
  const user = usersById.get(payload.sub);
  if (!user) {
    activeSessions.delete(payload.jti);
    res.status(401).json({ error: 'الحساب غير موجود.' });
    return;
  }
  req.auth = { user, payload };
  next();
}

async function startServer() {
  const app = express();
  app.set('trust proxy', true);
  app.disable('x-powered-by');

  app.use(express.json({ limit: '16kb' }));

  // Basic security response headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // 1. Live client IP detection endpoint
  app.get('/api/client-ip', (req, res) => {
    const ipInfo = extractClientIpInfo(req);
    res.setHeader('Cache-Control', 'no-store');
    res.json(ipInfo);
  });

  // 2. Non-sensitive auth status (whether any account exists + caller IP rate limit state)
  app.get('/api/security/status', (req, res) => {
    const ipInfo = extractClientIpInfo(req);
    const rateState = getRateLimitState(loginRateLimits, `ip:${ipInfo.ip}`, LOGIN_WINDOW_MS);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      hasRegisteredUsers: usersById.size > 0,
      registeredUsersCount: usersById.size,
      rateLimit: {
        isLocked: rateState.isLocked,
        retryAfterSeconds: rateState.retryAfterSeconds,
        remainingAttempts: Math.max(0, MAX_LOGIN_FAILURES - rateState.count),
        maxAttempts: MAX_LOGIN_FAILURES,
      },
    });
  });

  // 3. Register new user with server-side validation & scrypt hashing
  app.post('/api/auth/register', async (req, res) => {
    const ipInfo = extractClientIpInfo(req);
    const regRateKey = `reg:${ipInfo.ip}`;
    const regRateState = getRateLimitState(registerRateLimits, regRateKey, REGISTER_WINDOW_MS);

    if (regRateState.isLocked) {
      res.status(429).json({
        error: `تم تجاوز الحد المسموح لإنشاء الحسابات من هذا العنوان. حاول بعد ${regRateState.retryAfterSeconds} ثانية.`,
        retryAfterSeconds: regRateState.retryAfterSeconds,
      });
      return;
    }

    const rawName = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const email = validateEmailInput(req.body?.email);
    const passwordCheck = validatePasswordStrength(req.body?.password);

    if (rawName.length < 2 || rawName.length > 80) {
      res.status(400).json({ error: 'يجب أن يتراوح الاسم الكامل بين حرفين و80 حرفاً.' });
      return;
    }
    if (!email) {
      res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني صالح.' });
      return;
    }
    if (!passwordCheck.valid) {
      res.status(400).json({ error: passwordCheck.reason });
      return;
    }

    if (usersByEmail.has(email)) {
      res.status(409).json({ error: 'هذا البريد الإلكتروني مسجل بالفعل. يمكنك تسجيل الدخول مباشرة.' });
      return;
    }

    registerRateLimitHit(registerRateLimits, regRateKey, REGISTER_WINDOW_MS, MAX_REGISTRATIONS_PER_IP, LOCKOUT_DURATION_MS);

    try {
      const passwordHash = await hashPassword(req.body.password);
      const user: UserRecord = {
        id: crypto.randomUUID(),
        name: rawName,
        email,
        passwordHash,
        createdAt: new Date().toISOString(),
        createdIp: ipInfo.ip,
      };
      usersByEmail.set(email, user);
      usersById.set(user.id, user);

      const jti = crypto.randomUUID();
      const now = Date.now();
      const expiresAt = now + SESSION_TTL_MS;
      activeSessions.set(jti, {
        jti,
        userId: user.id,
        loginIp: ipInfo.ip,
        issuedAt: now,
        expiresAt,
      });

      const token = signToken({
        sub: user.id,
        jti,
        email: user.email,
        name: user.name,
        loginIp: ipInfo.ip,
        iat: now,
        exp: expiresAt,
      });

      recordAuditEvent(user.id, 'register', 'إنشاء حساب جديد وبدء جلسة موثقة', ipInfo.ip, ipInfo.userAgentSummary);

      res.status(201).json({
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          createdAt: user.createdAt,
          createdIp: user.createdIp,
        },
        session: {
          jtiPrefix: jti.slice(0, 8),
          loginIp: ipInfo.ip,
          currentIp: ipInfo.ip,
          ipMatches: true,
          issuedAt: new Date(now).toISOString(),
          expiresAt: new Date(expiresAt).toISOString(),
        },
        auditLog: auditLogsByUserId.get(user.id) || [],
      });
    } catch {
      res.status(500).json({ error: 'حدث خطأ أثناء تشفير البيانات. يرجى المحاولة مجدداً.' });
    }
  });

  // 4. Login with scrypt timing-safe verification + rate limiting
  app.post('/api/auth/login', async (req, res) => {
    const ipInfo = extractClientIpInfo(req);
    const ipLimitKey = `ip:${ipInfo.ip}`;
    const ipRateState = getRateLimitState(loginRateLimits, ipLimitKey, LOGIN_WINDOW_MS);

    if (ipRateState.isLocked) {
      res.status(429).json({
        error: `تم تقييد محاولات الدخول مؤقتاً للحماية من التخمين. انتظر ${ipRateState.retryAfterSeconds} ثانية.`,
        retryAfterSeconds: ipRateState.retryAfterSeconds,
        remainingAttempts: 0,
      });
      return;
    }

    const email = validateEmailInput(req.body?.email);
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!email || rawPassword.length === 0 || rawPassword.length > 128) {
      res.status(400).json({ error: 'يرجى إدخال بريد إلكتروني وكلمة مرور صالحة.' });
      return;
    }

    const user = usersByEmail.get(email);
    // Perform a dummy scrypt check even when user does not exist to prevent timing-based user enumeration
    const fakeHash = '00000000000000000000000000000000:' + '0'.repeat(128);
    const passwordMatches = user
      ? await verifyPassword(rawPassword, user.passwordHash)
      : await verifyPassword(rawPassword, fakeHash).then(() => false);

    if (!user || !passwordMatches) {
      const hit = registerRateLimitHit(
        loginRateLimits,
        ipLimitKey,
        LOGIN_WINDOW_MS,
        MAX_LOGIN_FAILURES,
        LOCKOUT_DURATION_MS,
      );
      const remaining = Math.max(0, MAX_LOGIN_FAILURES - hit.count);

      if (user) {
        recordAuditEvent(
          user.id,
          hit.lockedUntil > Date.now() ? 'rate_limited' : 'login_failed',
          hit.lockedUntil > Date.now()
            ? 'محاولة دخول فاشلة متكررة — تم تفعيل الحظر المؤقت'
            : 'محاولة تسجيل دخول بكلمة مرور غير صحيحة',
          ipInfo.ip,
          ipInfo.userAgentSummary,
        );
      }

      if (hit.lockedUntil > Date.now()) {
        res.status(429).json({
          error: 'تم تجاوز الحد الأقصى للمحاولات الفاشلة (5 محاولات). تم إيقاف المحاولات لمدة 60 ثانية.',
          retryAfterSeconds: Math.ceil((hit.lockedUntil - Date.now()) / 1000),
          remainingAttempts: 0,
        });
        return;
      }

      res.status(401).json({
        error: `البريد الإلكتروني أو كلمة المرور غير صحيحة. المحاولات المتبقية قبل التقييد: ${remaining}.`,
        remainingAttempts: remaining,
      });
      return;
    }

    // Successful login: reset rate limit counter for this IP
    loginRateLimits.delete(ipLimitKey);

    const jti = crypto.randomUUID();
    const now = Date.now();
    const expiresAt = now + SESSION_TTL_MS;

    activeSessions.set(jti, {
      jti,
      userId: user.id,
      loginIp: ipInfo.ip,
      issuedAt: now,
      expiresAt,
    });

    const token = signToken({
      sub: user.id,
      jti,
      email: user.email,
      name: user.name,
      loginIp: ipInfo.ip,
      iat: now,
      exp: expiresAt,
    });

    recordAuditEvent(user.id, 'login_success', 'تسجيل دخول ناجح والتحقق من كلمة المرور', ipInfo.ip, ipInfo.userAgentSummary);

    res.json({
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        createdAt: user.createdAt,
        createdIp: user.createdIp,
      },
      session: {
        jtiPrefix: jti.slice(0, 8),
        loginIp: ipInfo.ip,
        currentIp: ipInfo.ip,
        ipMatches: true,
        issuedAt: new Date(now).toISOString(),
        expiresAt: new Date(expiresAt).toISOString(),
      },
      auditLog: auditLogsByUserId.get(user.id) || [],
    });
  });

  // 5. Protected session inspection endpoint
  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    const ipInfo = extractClientIpInfo(req);
    const { user, payload } = req.auth!;
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        createdAt: user.createdAt,
        createdIp: user.createdIp,
      },
      session: {
        jtiPrefix: payload.jti.slice(0, 8),
        loginIp: payload.loginIp,
        currentIp: ipInfo.ip,
        ipMatches: payload.loginIp === ipInfo.ip,
        issuedAt: new Date(payload.iat).toISOString(),
        expiresAt: new Date(payload.exp).toISOString(),
      },
      auditLog: auditLogsByUserId.get(user.id) || [],
    });
  });

  // 6. Server-side token revocation on logout
  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    const ipInfo = extractClientIpInfo(req);
    const { user, payload } = req.auth!;
    activeSessions.delete(payload.jti);
    recordAuditEvent(user.id, 'logout', 'تسجيل خروج وإبطال رمز الجلسة من الخادم', ipInfo.ip, ipInfo.userAgentSummary);
    res.json({ ok: true });
  });

  // Vite middleware in dev, static serving in production
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();

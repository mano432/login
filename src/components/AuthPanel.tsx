import { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogOut,
  Mail,
  RefreshCw,
  ShieldAlert,
  User,
} from 'lucide-react';
import type { AuditEvent, AuthResponse, AuthUser, SecurityStatus, SessionInfo } from '../types/auth';

interface AuthPanelProps {
  mode: 'login' | 'register';
  onModeChange: (mode: 'login' | 'register') => void;
  securityStatus: SecurityStatus | null;
  authState: {
    token: string;
    user: AuthUser;
    session: SessionInfo;
    auditLog: AuditEvent[];
  } | null;
  onAuthSuccess: (data: AuthResponse) => void;
  onRefreshSession: () => Promise<void>;
  onLogout: () => Promise<void>;
  onRefreshSecurityStatus: () => Promise<void>;
  isVerifyingSession: boolean;
  isLoggingOut: boolean;
}

function formatArabicDateTime(iso: string): string {
  try {
    return new Intl.DateTimeFormat('ar-EG', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      day: 'numeric',
      month: 'short',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function AuthPanel({
  mode,
  onModeChange,
  securityStatus,
  authState,
  onAuthSuccess,
  onRefreshSession,
  onLogout,
  onRefreshSecurityStatus,
  isVerifyingSession,
  isLoggingOut,
}: AuthPanelProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [lockCountdown, setLockCountdown] = useState(0);

  useEffect(() => {
    if (securityStatus?.rateLimit.isLocked && securityStatus.rateLimit.retryAfterSeconds > 0) {
      setLockCountdown(securityStatus.rateLimit.retryAfterSeconds);
    }
  }, [securityStatus]);

  useEffect(() => {
    if (lockCountdown <= 0) return;
    const timer = window.setInterval(() => {
      setLockCountdown((prev) => {
        if (prev <= 1) {
          void onRefreshSecurityStatus();
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [lockCountdown, onRefreshSecurityStatus]);

  const passwordRules = [
    { label: '8 أحرف على الأقل', met: password.length >= 8 },
    { label: 'حرف كبير (A-Z)', met: /[A-Z]/.test(password) },
    { label: 'حرف صغير (a-z)', met: /[a-z]/.test(password) },
    { label: 'رقم (0-9)', met: /[0-9]/.test(password) },
    { label: 'رمز خاص (!@#$)', met: /[^A-Za-z0-9]/.test(password) },
  ];

  const isEmailValid = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
  const allPasswordRulesMet = passwordRules.every((rule) => rule.met);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);
    setStatusNotice(null);

    if (lockCountdown > 0 && mode === 'login') {
      setErrorMessage(`الحساب مقيد مؤقتاً. انتظر ${lockCountdown} ثانية قبل إعادة المحاولة.`);
      return;
    }

    if (mode === 'register' && name.trim().length < 2) {
      setErrorMessage('يرجى إدخال الاسم الكامل (حرفان على الأقل).');
      return;
    }

    if (!isEmailValid) {
      setErrorMessage('يرجى إدخال عنوان بريد إلكتروني صحيح.');
      return;
    }

    if (mode === 'register' && !allPasswordRulesMet) {
      setErrorMessage('يرجى استيفاء جميع شروط قوة كلمة المرور قبل المتابعة.');
      return;
    }

    if (mode === 'login' && password.length === 0) {
      setErrorMessage('يرجى إدخال كلمة المرور.');
      return;
    }

    setIsSubmitting(true);
    try {
      const endpoint = mode === 'register' ? '/api/auth/register' : '/api/auth/login';
      const bodyPayload =
        mode === 'register'
          ? { name: name.trim(), email: email.trim(), password }
          : { email: email.trim(), password };

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyPayload),
      });

      const data = await response.json();

      if (!response.ok) {
        if (typeof data.retryAfterSeconds === 'number' && data.retryAfterSeconds > 0) {
          setLockCountdown(data.retryAfterSeconds);
        }
        setErrorMessage(data.error || 'تعذر إتمام العملية. يرجى التحقق من البيانات.');
        void onRefreshSecurityStatus();
        return;
      }

      setPassword('');
      onAuthSuccess(data as AuthResponse);
      void onRefreshSecurityStatus();
    } catch {
      setErrorMessage('تعذر الاتصال بالخادم. يرجى المحاولة مرة أخرى.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleVerifyNow = async () => {
    setStatusNotice(null);
    await onRefreshSession();
    setStatusNotice('تم التحقق من صلاحية الجلسة وتطابق التوقيع مع الخادم بنجاح.');
  };

  if (authState) {
    const { user, session, auditLog } = authState;

    return (
      <section
        id="auth-workspace"
        className="bg-white border border-slate-200 rounded-xl p-6 sm:p-8 flex flex-col justify-between h-full"
      >
        <div>
          <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-100">
            <div>
              <p className="text-xs font-medium text-emerald-700 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>جلسة نشطة وموثقة بالخادم</span>
              </p>
              <h2 className="mt-1 text-xl font-bold text-slate-900">
                مرحباً، {user.name}
              </h2>
              <p dir="ltr" className="mt-0.5 text-sm font-mono text-slate-600 text-right">
                {user.email}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleVerifyNow}
                disabled={isVerifyingSession}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isVerifyingSession ? 'animate-spin' : ''}`} />
                <span>فحص الجلسة</span>
              </button>
              <button
                type="button"
                onClick={onLogout}
                disabled={isLoggingOut}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>{isLoggingOut ? 'جارٍ الإبطال...' : 'تسجيل الخروج'}</span>
              </button>
            </div>
          </div>

          {statusNotice && (
            <div
              role="status"
              className="mt-4 p-3 bg-emerald-50 border border-emerald-200 rounded-lg flex items-center gap-2 text-xs font-medium text-emerald-800"
            >
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>{statusNotice}</span>
            </div>
          )}

          <dl className="mt-6 grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-4 text-sm">
            <div className="pb-3 border-b border-slate-100">
              <dt className="text-xs text-slate-500">معرف الجلسة الموقّع (Bearer JTI)</dt>
              <dd dir="ltr" className="mt-1 font-mono tabular-nums font-semibold text-slate-900 text-right">
                {session.jtiPrefix}... · محفوظ في الذاكرة
              </dd>
            </div>

            <div className="pb-3 border-b border-slate-100">
              <dt className="text-xs text-slate-500">تطابق عنوان IP للجلسة</dt>
              <dd className="mt-1 font-semibold flex items-center gap-1.5">
                {session.ipMatches ? (
                  <>
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                    <span className="text-emerald-700">متطابق</span>
                    <span className="text-slate-400">·</span>
                    <span dir="ltr" className="font-mono tabular-nums text-slate-700 text-xs">
                      {session.currentIp}
                    </span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0" />
                    <span className="text-amber-700">تغير العنوان منذ الدخول</span>
                  </>
                )}
              </dd>
            </div>

            <div className="pb-3 border-b border-slate-100">
              <dt className="text-xs text-slate-500">وقت بدء الجلسة</dt>
              <dd className="mt-1 font-mono tabular-nums text-xs text-slate-800">
                {formatArabicDateTime(session.issuedAt)}
              </dd>
            </div>

            <div className="pb-3 border-b border-slate-100">
              <dt className="text-xs text-slate-500">انتهاء صلاحية الجلسة</dt>
              <dd className="mt-1 font-mono tabular-nums text-xs text-slate-800">
                {formatArabicDateTime(session.expiresAt)}
              </dd>
            </div>
          </dl>

          <div className="mt-6">
            <h3 className="text-xs font-semibold text-slate-700 mb-3">
              سجل التحقق والأحداث الأمنية لحسابك
            </h3>
            <div className="border border-slate-200 rounded-lg overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-right text-xs">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                    <tr>
                      <th className="py-2.5 px-3 font-semibold">الحدث</th>
                      <th className="py-2.5 px-3 font-semibold">عنوان IP</th>
                      <th className="py-2.5 px-3 font-semibold">التوقيت</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {auditLog.slice(0, 5).map((item) => (
                      <tr key={item.id} className="hover:bg-slate-50/70 transition-colors">
                        <td className="py-2.5 px-3 font-medium text-slate-800">
                          {item.label}
                        </td>
                        <td dir="ltr" className="py-2.5 px-3 font-mono tabular-nums text-slate-600 text-right">
                          {item.ip}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                          {formatArabicDateTime(item.timestamp)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>

        <p className="mt-5 pt-4 border-t border-slate-100 text-xs text-slate-500 leading-relaxed">
          عند الضغط على «تسجيل الخروج»، يتم حذف معرف الجلسة من سجل الجلسات النشطة في الخادم فوراً ولا يعود التوكن صالحاً للاستخدام.
        </p>
      </section>
    );
  }

  return (
    <section
      id="auth-workspace"
      className="bg-white border border-slate-200 rounded-xl p-6 sm:p-8 flex flex-col justify-between h-full"
    >
      <div>
        <div className="flex flex-wrap items-center justify-between gap-4 pb-5 border-b border-slate-100">
          <div>
            <p className="text-xs font-medium text-slate-500">
              تحقق مشفر بالخادم · Scrypt + HMAC Bearer
            </p>
            <h2 className="mt-1 text-xl font-bold text-slate-900">
              {mode === 'login' ? 'تسجيل الدخول إلى حسابك' : 'إنشاء حساب آمن جديد'}
            </h2>
          </div>

          <div
            role="tablist"
            aria-label="وضع المصادقة"
            className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'login'}
              onClick={() => {
                onModeChange('login');
                setErrorMessage(null);
              }}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'login'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              تسجيل الدخول
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'register'}
              onClick={() => {
                onModeChange('register');
                setErrorMessage(null);
              }}
              className={`px-3 py-1.5 text-xs font-semibold rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'register'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              حساب جديد
            </button>
          </div>
        </div>

        {securityStatus && !securityStatus.hasRegisteredUsers && mode === 'login' && (
          <div className="mt-4 p-3.5 bg-blue-50 border border-blue-200 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs text-blue-900">
            <span>لا يوجد أي حساب مسجل في الذاكرة بعد. أنشئ حسابك الأول خلال ثوانٍ لتجربة الدخول والتحقق.</span>
            <button
              type="button"
              onClick={() => {
                onModeChange('register');
                setErrorMessage(null);
              }}
              className="px-3 py-1.5 font-semibold text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              الانتقال لإنشاء حساب
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate className="mt-6 space-y-4">
          {mode === 'register' && (
            <div>
              <label htmlFor="full-name" className="block text-sm font-medium text-slate-800 mb-1.5">
                الاسم الكامل
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-400 absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="full-name"
                  type="text"
                  autoComplete="name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="مثال: سيف الدين محمد"
                  className="w-full pr-10 pl-3.5 py-2.5 text-sm text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/20 transition-colors"
                />
              </div>
            </div>
          )}

          <div>
            <label htmlFor="email-input" className="block text-sm font-medium text-slate-800 mb-1.5">
              البريد الإلكتروني
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-400 absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="email-input"
                type="email"
                dir="ltr"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.com"
                className="w-full pr-10 pl-3.5 py-2.5 text-sm text-right font-mono text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/20 transition-colors"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1.5">
              <label htmlFor="password-input" className="block text-sm font-medium text-slate-800">
                كلمة المرور
              </label>
              {mode === 'login' && securityStatus && (
                <span className="text-xs text-slate-500 font-mono tabular-nums">
                  المحاولات المتبقية: {lockCountdown > 0 ? 0 : securityStatus.rateLimit.remainingAttempts} / {securityStatus.rateLimit.maxAttempts}
                </span>
              )}
            </div>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-400 absolute right-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="password-input"
                type={showPassword ? 'text' : 'password'}
                dir="ltr"
                autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pr-10 pl-11 py-2.5 text-sm text-right font-mono text-slate-900 bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/20 transition-colors"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'إخفاء كلمة المرور' : 'إظهار كلمة المرور'}
                className="absolute left-2.5 top-1/2 -translate-y-1/2 p-1.5 text-slate-500 hover:text-slate-800 rounded-md cursor-pointer focus-visible:outline-2 focus-visible:outline-blue-600"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {mode === 'register' && (
            <div className="p-3.5 bg-slate-50 border border-slate-200 rounded-lg">
              <p className="text-xs font-semibold text-slate-700 mb-2">
                معايير التحقق من قوة كلمة المرور:
              </p>
              <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs">
                {passwordRules.map((rule) => (
                  <li
                    key={rule.label}
                    className={`flex items-center gap-1.5 ${
                      rule.met ? 'text-emerald-700 font-medium' : 'text-slate-500'
                    }`}
                  >
                    <CheckCircle2
                      className={`w-3.5 h-3.5 shrink-0 ${
                        rule.met ? 'text-emerald-600' : 'text-slate-300'
                      }`}
                    />
                    <span>{rule.label}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {lockCountdown > 0 && mode === 'login' && (
            <div
              role="alert"
              className="p-3.5 bg-amber-50 border border-amber-200 rounded-lg flex items-start gap-2.5 text-xs text-amber-900"
            >
              <ShieldAlert className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">تم تفعيل الحماية المؤقتة ضد التخمين (Rate Limiting)</p>
                <p className="mt-0.5 font-mono tabular-nums">
                  الوقت المتبقي لإعادة الفتح: {lockCountdown} ثانية
                </p>
              </div>
            </div>
          )}

          {errorMessage && (
            <div
              role="alert"
              className="p-3.5 bg-red-50 border border-red-200 rounded-lg flex items-start gap-2.5 text-xs text-red-800"
            >
              <AlertCircle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
              <p className="leading-relaxed">{errorMessage}</p>
            </div>
          )}

          <button
            type="submit"
            disabled={isSubmitting || (mode === 'login' && lockCountdown > 0)}
            className="w-full py-2.5 px-4 text-sm font-semibold text-white bg-slate-900 hover:bg-slate-800 disabled:bg-slate-400 rounded-lg transition-colors flex items-center justify-center gap-2 cursor-pointer disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
          >
            <KeyRound className="w-4 h-4" />
            <span>
              {isSubmitting
                ? 'جارٍ التحقق والتشفير...'
                : mode === 'register'
                  ? 'إنشاء الحساب وتوثيق الجلسة'
                  : 'تسجيل الدخول الآمن'}
            </span>
          </button>
        </form>
      </div>

      <p className="mt-6 pt-4 border-t border-slate-100 text-xs text-slate-500 leading-relaxed">
        لا يتم تخزين كلمة المرور كنص صريح أو إرسال التوكن إلى <span className="font-mono">localStorage</span>؛ يتم التحقق من كل طلب مباشرة على الخادم.
      </p>
    </section>
  );
}

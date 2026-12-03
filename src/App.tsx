import { useCallback, useEffect, useState } from 'react';
import { AuthPanel } from './components/AuthPanel';
import { ClientIpPanel } from './components/ClientIpPanel';
import { TopBar } from './components/TopBar';
import { UsageAndSecurityGuide } from './components/UsageAndSecurityGuide';
import type { AuditEvent, AuthResponse, AuthUser, ClientIpInfo, SecurityStatus, SessionInfo } from './types/auth';

interface ActiveAuthState {
  token: string;
  user: AuthUser;
  session: SessionInfo;
  auditLog: AuditEvent[];
}

export default function App() {
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [ipInfo, setIpInfo] = useState<ClientIpInfo | null>(null);
  const [ipLoading, setIpLoading] = useState(true);
  const [ipError, setIpError] = useState<string | null>(null);
  const [securityStatus, setSecurityStatus] = useState<SecurityStatus | null>(null);
  const [authState, setAuthState] = useState<ActiveAuthState | null>(null);
  const [isVerifyingSession, setIsVerifyingSession] = useState(false);
  const [isLoggingOut, setIsLoggingOut] = useState(false);

  const fetchClientIp = useCallback(async () => {
    setIpLoading(true);
    setIpError(null);
    try {
      const response = await fetch('/api/client-ip', { cache: 'no-store' });
      if (!response.ok) {
        throw new Error('استجابة غير صالحة من الخادم');
      }
      const data = (await response.json()) as ClientIpInfo;
      setIpInfo(data);
    } catch {
      setIpError('تعذر الاتصال بنقطة فحص الشبكة.');
    } finally {
      setIpLoading(false);
    }
  }, []);

  const fetchSecurityStatus = useCallback(async () => {
    try {
      const response = await fetch('/api/security/status', { cache: 'no-store' });
      if (!response.ok) return;
      const data = (await response.json()) as SecurityStatus;
      setSecurityStatus(data);
    } catch {
      // Ignore transient background status fetch errors
    }
  }, []);

  useEffect(() => {
    void fetchClientIp();
    void fetchSecurityStatus();
  }, [fetchClientIp, fetchSecurityStatus]);

  const handleAuthSuccess = useCallback((data: AuthResponse) => {
    setAuthState({
      token: data.token,
      user: data.user,
      session: data.session,
      auditLog: data.auditLog,
    });
  }, []);

  const handleRefreshSession = useCallback(async () => {
    if (!authState?.token) return;
    setIsVerifyingSession(true);
    try {
      const response = await fetch('/api/auth/me', {
        headers: {
          Authorization: `Bearer ${authState.token}`,
        },
        cache: 'no-store',
      });
      if (!response.ok) {
        setAuthState(null);
        return;
      }
      const data = (await response.json()) as Omit<AuthResponse, 'token'>;
      setAuthState((prev) =>
        prev
          ? {
              token: prev.token,
              user: data.user,
              session: data.session,
              auditLog: data.auditLog,
            }
          : null,
      );
    } finally {
      setIsVerifyingSession(false);
    }
  }, [authState?.token]);

  const handleLogout = useCallback(async () => {
    if (!authState?.token) return;
    setIsLoggingOut(true);
    try {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${authState.token}`,
        },
      });
    } finally {
      setAuthState(null);
      setIsLoggingOut(false);
      void fetchSecurityStatus();
    }
  }, [authState?.token, fetchSecurityStatus]);

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <TopBar
        isAuthenticated={authState !== null}
        authMode={authMode}
        onSwitchMode={setAuthMode}
        onLogout={handleLogout}
        isLoggingOut={isLoggingOut}
      />

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-10 sm:py-12 space-y-16">
        <div className="space-y-8">
          <div className="max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
              <span>مصادقة محمية بالخادم</span>
              <span aria-hidden="true">·</span>
              <span>تشفير كلمات المرور عبر Scrypt</span>
              <span aria-hidden="true">·</span>
              <span>كشف عنوان IP المباشر</span>
            </div>
            <h1 className="mt-2.5 text-3xl sm:text-4xl font-bold text-slate-900 tracking-tight text-balance">
              تسجيل الدخول الآمن والتحقق من هوية الاتصال
            </h1>
            <p className="mt-3 text-base text-slate-600 leading-relaxed max-w-2xl">
              جرّب إنشاء حساب أو تسجيل الدخول مع فحص مباشر لعنوان الـ IP الخاص بك، واستعرض آليات التحقق وتأمين بيانات المستخدم المطبّقة بين المتصفح والخادم.
            </p>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-7">
              <AuthPanel
                mode={authMode}
                onModeChange={setAuthMode}
                securityStatus={securityStatus}
                authState={authState}
                onAuthSuccess={handleAuthSuccess}
                onRefreshSession={handleRefreshSession}
                onLogout={handleLogout}
                onRefreshSecurityStatus={fetchSecurityStatus}
                isVerifyingSession={isVerifyingSession}
                isLoggingOut={isLoggingOut}
              />
            </div>

            <div className="lg:col-span-5">
              <ClientIpPanel
                ipInfo={ipInfo}
                isLoading={ipLoading}
                error={ipError}
                onRefresh={fetchClientIp}
              />
            </div>
          </div>
        </div>

        <UsageAndSecurityGuide />
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 py-6 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500">
          <p>بوابة الدخول الآمن والتحقق من الهوية</p>
          <div className="flex items-center gap-4">
            <a href="#auth-workspace" className="hover:text-slate-800 transition-colors">
              بوابة الدخول
            </a>
            <a href="#ip-inspector" className="hover:text-slate-800 transition-colors">
              فحص IP
            </a>
            <a href="#usage-guide" className="hover:text-slate-800 transition-colors">
              دليل الاستخدام
            </a>
            <a href="#security-architecture" className="hover:text-slate-800 transition-colors">
              آليات الأمان
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

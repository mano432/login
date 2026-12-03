interface TopBarProps {
  isAuthenticated: boolean;
  authMode: 'login' | 'register';
  onSwitchMode: (mode: 'login' | 'register') => void;
  onLogout: () => void;
  isLoggingOut: boolean;
}

export function TopBar({
  isAuthenticated,
  authMode,
  onSwitchMode,
  onLogout,
  isLoggingOut,
}: TopBarProps) {
  return (
    <header className="sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-slate-200">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
        <a
          href="#auth-workspace"
          className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
        >
          بوابة الأمان
        </a>

        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
          <a
            href="#auth-workspace"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            تسجيل الدخول
          </a>
          <a
            href="#ip-inspector"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            عنوان IP
          </a>
          <a
            href="#usage-guide"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            دليل الاستخدام
          </a>
          <a
            href="#security-architecture"
            className="hover:text-slate-900 hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            التحقق والأمان
          </a>
        </nav>

        <div className="flex items-center shrink-0">
          {isAuthenticated ? (
            <button
              type="button"
              onClick={onLogout}
              disabled={isLoggingOut}
              className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              {isLoggingOut ? 'جارٍ الخروج...' : 'تسجيل الخروج'}
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                onSwitchMode(authMode === 'login' ? 'register' : 'login');
                document.getElementById('auth-workspace')?.scrollIntoView({ behavior: 'smooth' });
              }}
              className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              {authMode === 'login' ? 'إنشاء حساب' : 'تسجيل الدخول'}
            </button>
          )}
        </div>
      </div>
    </header>
  );
}

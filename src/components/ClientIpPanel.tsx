import { useState } from 'react';
import { Check, Copy, Globe, RefreshCw, ShieldCheck, AlertTriangle } from 'lucide-react';
import type { ClientIpInfo } from '../types/auth';

interface ClientIpPanelProps {
  ipInfo: ClientIpInfo | null;
  isLoading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export function ClientIpPanel({ ipInfo, isLoading, error, onRefresh }: ClientIpPanelProps) {
  const [copied, setCopied] = useState(false);

  const handleCopyIp = async () => {
    if (!ipInfo?.ip) return;
    try {
      await navigator.clipboard.writeText(ipInfo.ip);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section
      id="ip-inspector"
      className="bg-white border border-slate-200 rounded-xl p-6 sm:p-8 flex flex-col justify-between h-full"
    >
      <div>
        <div className="flex items-start justify-between gap-4 pb-5 border-b border-slate-100">
          <div>
            <p className="text-xs font-medium text-slate-500">
              فحص الشبكة المباشر · استجابة الخادم
            </p>
            <h2 className="mt-1 text-xl font-bold text-slate-900">
              عنوان IP الحالي الخاص بك
            </h2>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            className="inline-flex items-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            aria-label="تحديث عنوان IP"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            <span>تحديث</span>
          </button>
        </div>

        {isLoading && !ipInfo ? (
          <div className="py-8 space-y-4" aria-live="polite">
            <div className="h-16 bg-slate-100 rounded-lg animate-pulse" />
            <div className="grid grid-cols-2 gap-4">
              <div className="h-14 bg-slate-100 rounded-lg animate-pulse" />
              <div className="h-14 bg-slate-100 rounded-lg animate-pulse" />
            </div>
          </div>
        ) : error ? (
          <div className="mt-6 p-4 bg-red-50 border border-red-200 rounded-lg flex items-start gap-3 text-sm text-red-800">
            <AlertTriangle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold">تعذر جلب عنوان IP</p>
              <p className="mt-1 text-xs text-red-700">{error}</p>
            </div>
          </div>
        ) : ipInfo ? (
          <div className="mt-6 space-y-6">
            <div className="p-4 sm:p-5 bg-slate-50 border border-slate-200 rounded-lg flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <Globe className="w-3.5 h-3.5 text-blue-600 shrink-0" />
                  <span>العنوان المكتشف من الخادم</span>
                </div>
                <p
                  dir="ltr"
                  className="mt-1.5 text-2xl sm:text-3xl font-semibold font-mono tabular-nums text-slate-900 tracking-tight break-all text-right sm:text-left"
                >
                  {ipInfo.ip}
                </p>
              </div>
              <button
                type="button"
                onClick={handleCopyIp}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600" />
                    <span className="text-emerald-700">تم النسخ</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-slate-600" />
                    <span>نسخ العنوان</span>
                  </>
                )}
              </button>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-4 text-sm">
              <div className="pb-3 border-b border-slate-100">
                <dt className="text-xs text-slate-500">إصدار البروتوكول والنطاق</dt>
                <dd className="mt-1 font-semibold text-slate-900 flex items-center gap-2">
                  <span className="font-mono tabular-nums">{ipInfo.version}</span>
                  <span aria-hidden="true" className="text-slate-300">·</span>
                  <span className={ipInfo.isPrivateOrLoopback ? 'text-amber-700' : 'text-emerald-700'}>
                    {ipInfo.isPrivateOrLoopback ? 'شبكة محلية / خاصة' : 'عنوان إنترنت عام'}
                  </span>
                </dd>
              </div>

              <div className="pb-3 border-b border-slate-100">
                <dt className="text-xs text-slate-500">بروتوكول الاتصال</dt>
                <dd className="mt-1 font-semibold font-mono tabular-nums text-slate-900">
                  {ipInfo.protocol}
                </dd>
              </div>

              <div className="pb-3 border-b border-slate-100">
                <dt className="text-xs text-slate-500">عنوان المقبس المباشر (Socket IP)</dt>
                <dd dir="ltr" className="mt-1 font-mono tabular-nums text-slate-800 text-right">
                  {ipInfo.socketIp}
                </dd>
              </div>

              <div className="pb-3 border-b border-slate-100">
                <dt className="text-xs text-slate-500">المتصفح والنظام</dt>
                <dd className="mt-1 font-medium text-slate-800 truncate">
                  {ipInfo.userAgentSummary}
                </dd>
              </div>
            </dl>

            <div className="space-y-2">
              <p className="text-xs font-semibold text-slate-700">
                سلسلة التوجيه المكتشفة (Proxy Headers)
              </p>
              <div className="text-xs text-slate-600 leading-relaxed">
                {ipInfo.proxyChain.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums" dir="ltr">
                    {ipInfo.proxyChain.map((hop, idx) => (
                      <span key={`${hop}-${idx}`} className="inline-flex items-center gap-2">
                        <span className="text-slate-800 font-medium">{hop}</span>
                        {idx < ipInfo.proxyChain.length - 1 && (
                          <span aria-hidden="true" className="text-slate-400">←</span>
                        )}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="text-slate-500">
                    اتصال مباشر بدون ترويسة <span className="font-mono">X-Forwarded-For</span>، تم الاعتماد على <span className="font-mono">Socket IP</span>.
                  </p>
                )}
              </div>
            </div>
          </div>
        ) : null}
      </div>

      <div className="mt-6 pt-4 border-t border-slate-100 flex items-start gap-2.5 text-xs text-slate-600 leading-relaxed">
        <ShieldCheck className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
        <p>
          يتم ربط عنوان الـ IP هذا تلقائياً بمحاولات تسجيل الدخول وتقييد المعدل (<span className="font-mono">Rate Limiting</span>) ومراقبة تغير العنوان أثناء الجلسة النشطة.
        </p>
      </div>
    </section>
  );
}

const usageSteps = [
  {
    index: '01.',
    title: 'إنشاء حساب جديد أو تسجيل الدخول',
    body: 'انتقل إلى تبويب «حساب جديد» وأدخل اسمك وبريدك الإلكتروني وكلمة مرور تستوفي الشروط الخمسة (8 أحرف فأكثر، حرف كبير وصغير، رقم، ورمز خاص). بمجرد الإرسال يشتق الخادم بصمة كلمة المرور عبر scrypt ويفتح لك جلسة فورية.',
  },
  {
    index: '02.',
    title: 'معرفة عنوان IP الحالي وسلسلة الاتصال',
    body: 'في البطاقة المجاورة «عنوان IP الحالي الخاص بك»، يقرأ الخادم عنوانك الحقيقي من ترويسات الشبكة (X-Forwarded-For / CF-Connecting-IP / Socket IP) ويعرض نوع البروتوكول (IPv4 أو IPv6) مع إمكانية نسخه أو تحديثه لحظياً.',
  },
  {
    index: '03.',
    title: 'اختبار الحماية من التخمين (Rate Limiting)',
    body: 'جرّب تسجيل الخروج ثم إدخال كلمة مرور خاطئة 5 مرات متتالية. ستلاحظ تناقص عدّاد المحاولات المتبقية ثم قفل الدخول لمدة 60 ثانية مع استجابة HTTP 429 مرتبطة بعنوان الـ IP الخاص بك.',
  },
  {
    index: '04.',
    title: 'التحقق من الجلسة وإبطال التوكن عند الخروج',
    body: 'بعد الدخول، استخدم زر «فحص الجلسة» للتحقق من تطابق التوقيع الرقمي وتطابق عنوان الـ IP الحالي مع عنوان الدخول، ثم اضغط «تسجيل الخروج» لإبطال التوكن نهائياً في الخادم.',
  },
];

const securityPillars = [
  {
    index: '01.',
    title: 'التحقق المزدوج وتنظيف المدخلات (Client + Server Validation)',
    description:
      'التحقق في المتصفح يحسّن تجربة المستخدم فقط، ولا يُعتمد عليه أمنياً. لذلك يعيد الخادم فحص البريد الإلكتروني بعد إزالة الفراغات وتحويله لأحرف صغيرة، ويفرض حدود طول صارمة وصيغة كلمة المرور في مسارات الإدخال قبل معالجتها.',
  },
  {
    index: '02.',
    title: 'تجزئة كلمات المرور بخوارزمية Scrypt وملح عشوائي (Salt)',
    description:
      'لا تُحفظ كلمة المرور أبداً بشكلها الأصلي. يولّد الخادم ملحاً عشوائياً (16 بايت) لكل مستخدم ثم يشغّل دالة scrypt المكلفة حسابياً، مما يجعل هجمات الجداول الجاهزة (Rainbow Tables) والتخمين السريع غير مجدية.',
  },
  {
    index: '03.',
    title: 'المقارنة الثابتة زمنياً (Timing-Safe Comparison)',
    description:
      'عند مطابقة بصمة كلمة المرور أو توقيع التوكن، تُستخدم دالة crypto.timingSafeEqual لمنع المهاجم من استنتاج الحروف الصحيحة عبر قياس الفروق الدقيقة في زمن استجابة الخادم، مع تنفيذ فحص وهمي حتى لو لم يكن البريد مسجلاً لمنع كشف وجود الحسابات.',
  },
  {
    index: '04.',
    title: 'توكن موقّع بـ HMAC-SHA256 محفوظ في الذاكرة فقط',
    description:
      'يُصدر الخادم رمز جلسة موقّعاً رقمياً بمدة صلاحية 30 دقيقة ومعرف فريد (JTI) مسجل في الخادم. يُحتفظ بالرمز داخل ذاكرة React في المتصفح ولا يُخزّن في localStorage لتقليل خطر سرقته عبر هجمات حقن السكربت (XSS)، مع إمكانية إبطاله فوراً عند تسجيل الخروج.',
  },
  {
    index: '05.',
    title: 'تقييد المحاولات الفاشلة المرتبط بـ IP (Brute-Force Protection)',
    description:
      'يرصد الخادم عدد المحاولات الفاشلة لكل عنوان IP خلال نافذة زمنية مدتها 5 دقائق. بعد 5 إخفاقات متتالية، يُفعّل قفل مؤقت لمدة 60 ثانية برمز حالة 429 لمنع التخمين الآلي على كلمات المرور.',
  },
  {
    index: '06.',
    title: 'استخراج عنوان IP الحقيقي بشكل آمن خلف الوكلاء (Trust Proxy)',
    description:
      'عند عمل التطبيق خلف موازن أحمال أو وكيل عكسي (Reverse Proxy)، يحمل الطلب ترويسات مثل X-Forwarded-For. يتحقق الخادم من صحة صيغة كل عنوان عبر net.isIP ويزيل بادئة ::ffff: لعناوين IPv4 ويقارنه بـ Socket IP لمنع تزوير الترويسات.',
  },
];

const securityMatrix = [
  {
    layer: 'إدخال البيانات',
    mechanism: 'فحص الصيغة، الطول الأقصى، وتوحيد البريد',
    threat: 'حقن البيانات المشوهة وتجاوز فحص المتصفح',
  },
  {
    layer: 'تخزين كلمات المرور',
    mechanism: 'Scrypt (N=16384) + Salt 16-byte عشوائي',
    threat: 'كشف كلمات المرور عند تسرب قاعدة البيانات',
  },
  {
    layer: 'التحقق من الدخول',
    mechanism: 'timingSafeEqual + فحص وهمي + رسائل موحدة',
    threat: 'هجمات التوقيت (Timing Attacks) وكشف الحسابات',
  },
  {
    layer: 'إدارة الجلسة',
    mechanism: 'HMAC-SHA256 Bearer في الذاكرة + قائمة إلغاء JTI',
    threat: 'سرقة التوكن عبر XSS وإعادة استخدامه بعد الخروج',
  },
  {
    layer: 'تقييد المحاولات',
    mechanism: 'قفل 60 ثانية بعد 5 محاولات فاشلة لكل IP',
    threat: 'هجمات القوة الغاشمة وتخمين كلمات المرور',
  },
  {
    layer: 'كشف عنوان IP',
    mechanism: 'تفعيل trust proxy + التحقق عبر net.isIP',
    threat: 'تزوير ترويسات X-Forwarded-For لتجاوز الحظر',
  },
];

export function UsageAndSecurityGuide() {
  return (
    <div className="space-y-16">
      <section id="usage-guide" className="pt-8 border-t border-slate-200">
        <div className="max-w-2xl">
          <p className="text-xs font-medium text-slate-500">
            التشغيل والاختبار العملي
          </p>
          <h2 className="mt-1.5 text-2xl sm:text-3xl font-bold text-slate-900 text-balance">
            طريقة استخدام صفحة تسجيل الدخول وفحص الـ IP
          </h2>
          <p className="mt-2.5 text-sm sm:text-base text-slate-600 leading-relaxed">
            اتبع الخطوات التالية لتجربة دورة المصادقة الكاملة والتحقق الفعلي من استجابات الخادم.
          </p>
        </div>

        <div className="mt-8 grid grid-cols-1 md:grid-cols-2 gap-6">
          {usageSteps.map((step) => (
            <article
              key={step.index}
              className="bg-white border border-slate-200 rounded-xl p-6"
            >
              <div className="flex items-baseline gap-2.5">
                <span className="font-mono tabular-nums text-sm font-semibold text-blue-600 shrink-0">
                  {step.index}
                </span>
                <h3 className="text-base font-bold text-slate-900">
                  {step.title}
                </h3>
              </div>
              <p className="mt-3 text-sm text-slate-600 leading-relaxed">
                {step.body}
              </p>
            </article>
          ))}
        </div>
      </section>

      <section id="security-architecture" className="pt-8 border-t border-slate-200">
        <div className="max-w-2xl">
          <p className="text-xs font-medium text-slate-500">
            هندسة الحماية والتحقق
          </p>
          <h2 className="mt-1.5 text-2xl sm:text-3xl font-bold text-slate-900 text-balance">
            كيفية التحقق من بيانات المستخدم وتأمينها بشكل فعال
          </h2>
          <p className="mt-2.5 text-sm sm:text-base text-slate-600 leading-relaxed">
            تعتمد البوابة على ست طبقات دفاع متكاملة تعمل بين المتصفح والخادم لحماية بيانات الاعتماد والجلسات.
          </p>
        </div>

        <div className="mt-8 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {securityPillars.map((pillar) => (
            <article
              key={pillar.index}
              className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col justify-between"
            >
              <div>
                <span className="font-mono tabular-nums text-xs font-semibold text-blue-600">
                  {pillar.index}
                </span>
                <h3 className="mt-1.5 text-base font-bold text-slate-900 leading-snug">
                  {pillar.title}
                </h3>
                <p className="mt-3 text-sm text-slate-600 leading-relaxed">
                  {pillar.description}
                </p>
              </div>
            </article>
          ))}
        </div>

        <div className="mt-10 bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 bg-slate-50/60">
            <h3 className="text-sm font-bold text-slate-900">
              ملخص طبقات التحقق والحماية المطبّقة في النظام
            </h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-right text-sm">
              <thead className="border-b border-slate-200 text-xs text-slate-500 bg-slate-50/40">
                <tr>
                  <th className="py-3 px-6 font-semibold">الطبقة</th>
                  <th className="py-3 px-6 font-semibold">الآلية المطبّقة فعلياً</th>
                  <th className="py-3 px-6 font-semibold">التهديد الذي تمنعه</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {securityMatrix.map((row) => (
                  <tr key={row.layer} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3.5 px-6 font-semibold text-slate-900 whitespace-nowrap">
                      {row.layer}
                    </td>
                    <td className="py-3.5 px-6 text-slate-700 font-medium">
                      {row.mechanism}
                    </td>
                    <td className="py-3.5 px-6 text-slate-600">
                      {row.threat}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  );
}

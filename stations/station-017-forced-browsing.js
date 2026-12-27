// المحطة 17 — استعراض مباشر: الصفحة مخفية من القائمة، والمسار مفتوح.
// الفكرة: الواجهة بتخفي زر «الإدارة» للمستخدم العادي، لكن الخادم ما بيسألش عن الدور.
// الدفاع: تحقق من الصلاحية على السيرفر لكل مسار، وبشكل افتراضي «امنع».
SEC.define({
  num: 17, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'استعراض مباشر: الصفحة مخفية مش محمية', en: 'Forced browsing: hidden is not protected' },
  subtitle: { ar: 'الزر اتشال، المسار فضل', en: 'the button is gone, the route is not' },
  card: {
    ar: 'زر الإدارة مش ظاهر لحسابك، لكن المسار /admin/users بيرد عادي. الإخفاء في الواجهة مش صلاحية — أي حد يكتب العنوان بيوصل.',
    en: 'The admin button is not shown to your account, but /admin/users answers anyway. Hiding a link in the UI is not authorization: typing the address reaches it.'
  },
  fact: {
    ar: 'الكود بيرسم القائمة حسب الدور، لكن الـroute نفسه مالوش أي فحص: <code>app.get(\'/admin/users\', handler)</code>. المتصفح ما بيمنعش حاجة، وأي أداة (curl) بتعدّي. الفحص في الواجهة تحسين تجربة، والفحص على السيرفر هو الأمان.',
    en: 'The code draws the menu according to the role, but the route itself has no check: <code>app.get(\'/admin/users\', handler)</code>. The browser enforces nothing, and any tool (curl) goes straight through. A UI check is a convenience; a server check is the security.'
  },
  tryThis: {
    ar: 'جرّب بصلاحية «عميل» واطلب المسار: هتلاقي كل المستخدمين. بعدها فعّل الدفاع: نفس الطلب بيرجع 403، والسجل بيسجّل المحاولة.',
    en: 'Run it as a customer and ask for the route: every user comes back. Then switch the defence on: the same request returns 403, and the log records the attempt.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الإخفاء مش تحكم في الوصول. كل مسار على السيرفر لازم يسأل «مين مسموح له؟» — و<b>افتراضيًا امنع</b>، وبعدين اسمح للاستثناءات.',
    en: '<b>Takeaway:</b> hiding is not access control. Every server route must ask "who is allowed here?", with a <b>deny-by-default</b> posture and explicit exceptions.'
  },
  source: { label: 'OWASP Top 10:2025 — A01 Broken Access Control', url: 'https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/' },
  mitre: 'T1078',
  target: {
    name: { ar: 'متجر نور — لوحة الإدارة', en: 'Noor Shop — admin panel' },
    url: 'https://shop.example/admin/users',
    stack: { ar: 'Express 4، القائمة تُرسم حسب الدور، بدون middleware للصلاحية', en: 'Express 4, menu drawn by role, no authorization middleware' },
    holds: { ar: 'قائمة كل المستخدمين مع أدوارهم وحالة حساباتهم', en: 'every user with role and account status' }
  },
  control: {
    name: { ar: 'تحقق على السيرفر لكل مسار (deny by default)', en: 'Server-side check on every route (deny by default)' },
    layer: { ar: 'طبقة المسارات', en: 'the routing layer' },
    how: {
      ar: 'middleware بيتنفّذ قبل كل معالج: <code>requireRole(\'admin\')</code> على مسارات <code>/admin/*</code>، ورفض افتراضي لأي مسار مش معلن عنه. الاختبار المتكرر: حساب عميل يحاول كل مسار إداري في اختبارات آلية.',
      en: 'Middleware runs before every handler: <code>requireRole(\'admin\')</code> on <code>/admin/*</code>, with a default deny for undeclared routes. The repeatable test: a customer account tries every admin route in an automated test.'
    }
  },
  payload: {
    label: { ar: 'المسار المطلوب', en: 'the path requested' },
    value: '/admin/users',
    presets: [
      { label: { ar: 'المستخدمون', en: 'users' }, value: '/admin/users' },
      { label: { ar: 'الإعدادات', en: 'settings' }, value: '/admin/settings' },
      { label: { ar: 'مسار عادي', en: 'an ordinary path' }, value: '/profile' }
    ]
  },
  choice: {
    label: { ar: 'دور الحساب', en: 'account role' },
    options: [
      { label: { ar: 'عميل', en: 'customer' }, value: 'customer' },
      { label: { ar: 'دعم فني', en: 'support' }, value: 'support' }
    ]
  },
  metrics: [
    { key: 'rows', label: { ar: 'صفوف ظهرت', en: 'rows returned' } },
    { key: 'role', label: { ar: 'الدور', en: 'role' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var path = (p.payload || '/admin/users').trim();
    var role = p.choice || 'customer';
    var adminPath = /^\/admin\//.test(path);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET ' + path + ' HTTP/1.1  Host: shop.example' });
    lines.push({ k: 'req', t: 'Cookie: sid=a41c9e…  (session role=' + role + ')' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'router  matched ' + path + '  → handler (no role check)' });
      if (adminPath) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  text/html  (24,118 bytes)' });
        lines.push({ k: 'res', t: '<table> sara@example / customer / active … 1,284 rows' });
        lines.push({ k: 'log', t: 'app  listUsers()  returned 1,284 rows to role=' + role });
        lines.push({ k: 'note', t: { ar: 'الخادم ما سألش عن الدور أصلًا: المسار بيرد على أي جلسة صحيحة. القائمة المخفية ما كانتش حماية.', en: 'The server never asked about the role: the route answers any valid session. The hidden menu was never protection.' } });
        verdict = { ok: true, text: { ar: 'كل المستخدمين ظهروا لحساب ' + (role === 'customer' ? 'عميل' : 'دعم فني') + ' — بيانات وأدوار.', en: 'Every user came back to a ' + role + ' account, with data and roles.' } };
        state = [
          { k: 'session_role', v: role },
          { k: 'route_guard', v: 'none' },
          { k: 'returned', v: '1,284 users (email, role, status)' },
          { k: 'next', v: '/admin/users?role=admin → the admin accounts' }
        ];
        metrics = { rows: '1,284', role: role, code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  your own profile page' });
        lines.push({ k: 'note', t: { ar: 'مسار عادي: الرد متوقع. جرّب مسارًا إداريًا.', en: 'An ordinary path: expected reply. Try an admin path.' } });
        verdict = { ok: false, text: { ar: 'مسار عادي: سلوك سليم.', en: 'An ordinary path: correct behaviour.' } };
        state = [{ k: 'session_role', v: role }, { k: 'returned', v: 'own profile only' }];
        metrics = { rows: '1', role: role, code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'authz  requireRole("admin")  session.role=' + role + '  → DENY' });
      if (adminPath) {
        lines.push({ k: 'res', t: 'HTTP/1.1 403 Forbidden  ·  {"error":"forbidden"}' });
        lines.push({ k: 'log', t: 'authz.warn denied user=sara role=' + role + ' path=' + path + ' ip=203.0.113.44' });
        lines.push({ k: 'note', t: { ar: 'الفحص قبل المعالج: المسار موجود لكن الجلسة ما تملكش الدور. والمحاولة بقت حدثًا في السجل.', en: 'The check runs before the handler: the route exists but the session lacks the role, and the attempt is now a logged event.' } });
        verdict = { ok: false, text: { ar: 'الطلب اترفض 403 قبل قراءة أي بيانات، والمحاولة مسجّلة.', en: 'Refused with 403 before any data was read, and the attempt is logged.' } };
        state = [
          { k: 'session_role', v: role },
          { k: 'guard', v: 'requireRole("admin") → DENY' },
          { k: 'rows_returned', v: '0' },
          { k: 'audit', v: 'authz.denied path=' + path }
        ];
        metrics = { rows: '0', role: role, code: '403' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  your own profile page' });
        verdict = { ok: false, text: { ar: 'مسار مسموح: الفحص ما بيمنعش الاستخدام العادي.', en: 'An allowed path: the check does not get in the way of normal use.' } };
        state = [{ k: 'guard', v: 'requireRole("customer") → ALLOW' }, { k: 'returned', v: 'own profile' }];
        metrics = { rows: '1', role: role, code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

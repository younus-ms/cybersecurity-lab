// المحطة 18 — رسائل الخطأ المفصّلة وقوائم المجلدات.
// الفكرة: صفحة الخطأ بترجّع مسار الملف ونسخة الإطار والاستعلام، والمجلد بيعرض محتواه.
// دي خريطة مجانية للمهاجم قبل أي هجوم. الدفاع: رسالة عامة + سجل داخلي + تعطيل القوائم.
SEC.define({
  num: 18, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'رسالة خطأ مفصّلة: خريطة الخادم مجانًا', en: 'A verbose error: a free map of the server' },
  subtitle: { ar: 'الأخطاء بتحكي كتير', en: 'errors talk too much' },
  card: {
    ar: 'خطأ في الاستعلام بيرجّع نص SQL ومسار الملف ونسخة الإطار، والمجلد بيعرض ملفاته. المهاجم بيبني هجومه على المعلومات دي.',
    en: 'A query error returns the SQL, the file path and the framework version, and a folder lists its files. The attacker builds the attack on that information.'
  },
  fact: {
    ar: 'رسالة خطأ في بيئة التطوير مفيدة، وفي الإنتاج بتبقى تسريبًا: مسار <code>/var/app/src/controllers/product.js:41</code> بيقول لك هيكل المشروع، ونسخة الإطار بتقول لك أي ثغرة معروفة تناسبها، ونص الاستعلام بيقول لك أسماء الجداول. وقائمة المجلد بتوريك الملفات اللي ممكن تطلبها.',
    en: 'A stack trace is useful in development and a leak in production: the path <code>/var/app/src/controllers/product.js:41</code> reveals the project layout, the framework version points at a matching known CVE, and the query text names the tables. A directory listing shows what you can simply request.'
  },
  tryThis: {
    ar: 'جرّب الحمولة الأولى وشوف اللي بيرجع. بعدها جرّب مسار مجلد. بعدين فعّل الدفاع: رسالة عامة بمعرّف للمتابعة، والسجل الداخلي بس هو اللي فيه التفاصيل.',
    en: 'Run the first payload and read what comes back, then try the folder path. Switch the defence on: a generic message with a tracking id, with the detail kept in the internal log only.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> كل معلومة في رسالة الخطأ بتقلّل شغل المهاجم. <b>رسالة عامة + معرّف متابعة</b> بتحفظ التشخيص ليك وتمنع التسريب، و<b>قوائم المجلدات مقفولة</b>.',
    en: '<b>Takeaway:</b> every detail in an error message saves the attacker work. A <b>generic message with a tracking id</b> keeps diagnostics for you and blocks the leak, and <b>directory listings stay off</b>.'
  },
  source: { label: 'OWASP Top 10:2025 — A02 Security Misconfiguration', url: 'https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/' },
  mitre: 'T1592.002',
  target: {
    name: { ar: 'متجر نور — صفحة المنتج', en: 'Noor Shop — product page' },
    url: 'https://shop.example/product?id=7',
    stack: { ar: 'Node 20 + Express، NODE_ENV=development على الإنتاج', en: 'Node 20 + Express with NODE_ENV=development in production' },
    holds: { ar: 'مسارات المشروع وأسماء الجداول ونسخ المكتبات', en: 'project paths, table names and library versions' }
  },
  control: {
    name: { ar: 'رسالة خطأ عامة + معرّف متابعة + إغلاق القوائم', en: 'Generic error + correlation id + no listings' },
    layer: { ar: 'إعدادات الخادم والتطبيق', en: 'server and app configuration' },
    how: {
      ar: 'أي خطأ غير متوقع بيرجّع <code>500</code> بنص ثابت ومعرّف مثل <code>err-7f3a</code>، والتفاصيل الكاملة بتروح للسجل الداخلي بنفس المعرّف. <code>autoindex off</code> وإزالة ترويسات <code>X-Powered-By</code> و<code>Server</code> بالنسخة.',
      en: 'Any unexpected error returns <code>500</code> with fixed text and an id such as <code>err-7f3a</code>; the full detail goes to the internal log under the same id. <code>autoindex off</code>, and the <code>X-Powered-By</code> and versioned <code>Server</code> headers are removed.'
    }
  },
  payload: {
    label: { ar: 'الطلب', en: 'the request' },
    value: "product?id=abc'",
    presets: [
      { label: { ar: 'خطأ SQL', en: 'SQL error' }, value: "product?id=abc'" },
      { label: { ar: 'قائمة مجلد', en: 'folder listing' }, value: 'uploads/' },
      { label: { ar: 'طلب سليم', en: 'a valid request' }, value: 'product?id=7' }
    ]
  },
  metrics: [
    { key: 'paths', label: { ar: 'مسارات ظهرت', en: 'paths exposed' } },
    { key: 'bytes', label: { ar: 'بايت في الرد', en: 'bytes returned' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var q = (p.payload || '').trim();
    var sqlerr = /'|"|%27/.test(q) && !/^uploads/.test(q);
    var listing = /^uploads\/?$/.test(q);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /' + q + ' HTTP/1.1  Host: shop.example' });

    if (!p.defended) {
      lines.push({ k: 'res', t: 'X-Powered-By: Express 4.18.2  ·  Server: nginx/1.24.0 (Ubuntu)' });
      if (sqlerr) {
        lines.push({ k: 'res', t: 'HTTP/1.1 500 Internal Server Error  (3,914 bytes)' });
        lines.push({ k: 'res', t: 'SequelizeDatabaseError: You have an error in your SQL syntax near \'\'\' at line 1' });
        lines.push({ k: 'res', t: 'sql: SELECT id, name, price, stock FROM products WHERE id = abc\'' });
        lines.push({ k: 'res', t: 'at /var/app/src/controllers/product.js:41:19  ·  node_modules/sequelize/lib/dialects/mysql/query.js:242' });
        lines.push({ k: 'note', t: { ar: 'الرسالة دي بتقول: قاعدة البيانات MySQL/Sequelize، والجدول products، وأعمدة id/name/price/stock، ومسار الكود. خريطة كاملة بدون أي هجوم.', en: 'This message says: MySQL through Sequelize, a products table with id/name/price/stock, and the code path. A complete map, with no attack at all.' } });
        verdict = { ok: true, text: { ar: 'تسريب: اسم الجدول وأعمدته، مسار الملف، ونسخة الإطار في رد واحد.', en: 'A leak: the table and its columns, the file path and the framework version in one reply.' } };
        state = [
          { k: 'db', v: 'MySQL 8 via Sequelize' },
          { k: 'table', v: 'products (id, name, price, stock)' },
          { k: 'code_path', v: '/var/app/src/controllers/product.js:41' },
          { k: 'headers', v: 'X-Powered-By: Express 4.18.2' }
        ];
        metrics = { paths: '2', bytes: '3,914', code: '500' };
      } else if (listing) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  Index of /uploads' });
        lines.push({ k: 'res', t: '2026-11-02  invoices/   2026-11-14  backup-2026-11.zip   2026-12-01  avatar.php' });
        lines.push({ k: 'log', t: 'nginx  autoindex on' });
        lines.push({ k: 'note', t: { ar: 'القائمة بتحوّل التخمين لطلب مباشر: أسماء الملفات ظاهرة، وواحد منها سكربت.', en: 'The listing turns guessing into a direct request: the filenames are visible, and one of them is a script.' } });
        verdict = { ok: true, text: { ar: 'محتوى المجلد ظهر: نسخة احتياطية وملف سكربت بين الملفات.', en: 'The folder contents are exposed: a backup archive and a script among the files.' } };
        state = [
          { k: 'autoindex', v: 'on' },
          { k: 'files', v: 'invoices/, backup-2026-11.zip, avatar.php' },
          { k: 'next', v: 'GET /uploads/backup-2026-11.zip' }
        ];
        metrics = { paths: '1', bytes: '1,204', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  product 7, 240 EGP, in stock' });
        lines.push({ k: 'note', t: { ar: 'طلب سليم: الرد مفيد للمستخدم. المشكلة في ردود الأخطاء والقوائم، مش في الاستخدام العادي.', en: 'A valid request: the reply serves the user. The problem is in error replies and listings, not in normal use.' } });
        verdict = { ok: false, text: { ar: 'طلب سليم بدون تسريب.', en: 'A valid request with nothing leaked.' } };
        state = [{ k: 'product', v: 'id=7, 240 EGP, stock 18' }];
        metrics = { paths: '0', bytes: '2,104', code: '200' };
      }
    } else {
      lines.push({ k: 'res', t: 'Server: nginx  ·  (X-Powered-By removed)' });
      if (sqlerr || listing) {
        lines.push({ k: 'res', t: 'HTTP/1.1 500 Internal Server Error  (412 bytes)' });
        lines.push({ k: 'res', t: '{"error":"something went wrong","ref":"err-7f3a"}' });
        lines.push({ k: 'log', t: 'app.error ref=err-7f3a path=/' + q + ' detail="SequelizeDatabaseError near \'\'\'" (internal only)' });
        lines.push({ k: 'note', t: { ar: 'المستخدم شاف رسالة عامة ومعرّفًا؛ التفاصيل الكاملة في السجل الداخلي بنفس المعرّف. التشخيص محفوظ والتسريب مقفول.', en: 'The user saw a generic message and an id; the full detail sits in the internal log under that id. Diagnostics kept, leak closed.' } });
        verdict = { ok: false, text: { ar: 'مفيش تسريب: رسالة عامة ومعرّف متابعة، والقوائم مقفولة.', en: 'Nothing leaked: a generic message with a tracking id, and listings are off.' } };
        state = [
          { k: 'response', v: '{"error":"something went wrong","ref":"err-7f3a"}' },
          { k: 'internal_log', v: 'full stack under ref=err-7f3a' },
          { k: 'autoindex', v: 'off' },
          { k: 'headers', v: 'no version disclosure' }
        ];
        metrics = { paths: '0', bytes: '412', code: '500' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  product 7, 240 EGP, in stock' });
        verdict = { ok: false, text: { ar: 'طلب سليم: نفس النتيجة للمستخدم.', en: 'A valid request: the same result for the user.' } };
        state = [{ k: 'product', v: 'id=7, 240 EGP' }];
        metrics = { paths: '0', bytes: '2,104', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

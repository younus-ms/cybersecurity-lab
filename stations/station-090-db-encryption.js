// المحطة 90 — تشفير قاعدة البيانات: عمود واحد بيسقط كل شيء.
// الفكرة: تشفير القرص بيحمي الملف، مش بيحمي من استعلام. المحطة بتقارن
// تشفير القرص، تشفير الجدول، وتشفير الحقول الحساسة بمفاتيح منفصلة.
SEC.define({
  num: 90, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'تشفير قاعدة البيانات: العمود اللي بيسقط', en: 'Database encryption: the column that gives it away' },
  subtitle: { ar: 'قرص مشفر واستعلام مفتوح', en: 'An encrypted disk, an open query' },
  card: {
    ar: 'لو القرص مشفر والتطبيق بيقرا البيانات عادي، فأي حساب قاعدة بيانات مسروق بيقرا كل الأعمدة. تشفير الحقل نفسه بمفتاح منفصل هو اللي بيوقف ده.',
    en: 'If the disk is encrypted and the app reads data normally, any stolen database account reads every column. Encrypting the field itself with a separate key is what stops that.'
  },
  fact: {
    ar: 'ثلاث طبقات: <b>تشفير القرص</b> (بيحمي من سرقة الوسيط فقط)، <b>تشفير الجدول/المساحة</b> (بيحمي الملفات من غير ما يغيّر التطبيق)، و<b>تشفير الحقل</b> (بيحمي من حساب قاعدة بيانات مسروق، لكن بيمنع البحث المباشر في العمود). الاختيار بيتحدد بالسؤال: من اللي بتحميه منه؟',
    en: 'Three layers: <b>disk encryption</b> (protects against stolen media only), <b>tablespace encryption</b> (protects files without app changes), and <b>field encryption</b> (protects against a stolen database account, at the cost of searching that column directly). The choice follows the question: who are you protecting it from?'
  },
  tryThis: {
    ar: 'جرّب الطبقات الثلاثة بنفس الحساب المسروق وشوف بيقرا إيه. بعدها فعّل الدفاع: تشفير حقل بمفتاح منفصل مع فهارس آمنة.',
    en: 'Run all three layers with the same stolen account and see what it reads. Then switch the defence on: field encryption with a separate key and safe indexes.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> تشفير القرص بيحمي الوسيط، لا البيانات من حساب مسروق. <b>تشفير الحقل بمفتاح منفصل</b> هو اللي بيمنع القراءة.',
    en: '<b>Takeaway:</b> disk encryption protects the media, not the data from a stolen account. <b>Field encryption with a separate key</b> is what prevents the read.'
  },
  source: { label: 'OWASP Cryptographic Storage Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html' },
  mitre: 'T1552',
  target: {
    name: { ar: 'قاعدة بيانات العملاء', en: 'The customer database' },
    url: 'db://customers',
    stack: { ar: 'قرص مشفر، حساب تطبيق واسع', en: 'an encrypted disk, a broad app account' },
    holds: { ar: 'أرقام هوية وبيانات تواصل', en: 'identity numbers and contact data' }
  },
  control: {
    name: { ar: 'تشفير حقول بمفاتيح منفصلة', en: 'Field encryption with separate keys' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'الحقول الحساسة مشفرة على مستوى التطبيق بمفتاح منفصل عن قاعدة البيانات، والفهارس بتستخدم بصمات (hash) للبحث، والمفتاح في خدمة مفاتيح بصلاحية محدودة، والقراءة مسجّلة.',
      en: 'Sensitive fields are encrypted in the application with a key separate from the database, indexes use hashes for lookup, the key lives in a key service with restricted access, and reads are logged.'
    }
  },
  payload: {
    label: { ar: 'طبقة التشفير', en: 'encryption layer' },
    value: 'قرص فقط',
    presets: [
      { label: { ar: 'قرص فقط', en: 'disk only' }, value: 'قرص فقط' },
      { label: { ar: 'جدول مشفر', en: 'tablespace' }, value: 'جدول مشفر' },
      { label: { ar: 'حقول مشفرة', en: 'field encryption' }, value: 'حقول مشفرة' }
    ]
  },
  metrics: [
    { key: 'rows', label: { ar: 'صفوف مقروءة', en: 'rows read' } },
    { key: 'pii', label: { ar: 'بيانات ظاهرة', en: 'PII visible' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var disk = /قرص فقط/.test(t), table = /جدول/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'stolen app credential  ·  SELECT * FROM customers LIMIT 1000  ·  encryption: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (disk) {
        lines.push({ k: 'log', t: 'connection accepted  ·  query returns 1000 rows with national_id and phone in plain text' });
        lines.push({ k: 'res', t: 'full table readable with the stolen account  ·  disk encryption irrelevant to this path' });
        verdict = { ok: true, text: { ar: 'القرص مشفر، والاستعلام بيرجّع كل حاجة نصًا.', en: 'The disk is encrypted and the query returns everything as text.' } };
        state = [{ k: 'disk', v: 'encrypted' }, { k: 'query_result', v: '1000 plain rows' }, { k: 'pii_exposed', v: 'yes' }];
        metrics = { rows: '1000', pii: 'all', code: 'readable' };
      } else if (table) {
        lines.push({ k: 'log', t: 'tablespace encrypted at rest  ·  query still returns plain values to the session' });
        lines.push({ k: 'res', t: 'files protected  ·  stolen credential still reads 1000 rows' });
        lines.push({ k: 'note', t: { ar: 'تشفير المساحة بيحمي الملفات من الوصول المباشر، مش من الاستعلام.', en: 'Tablespace encryption protects files from direct access, not from a query.' } });
        verdict = { ok: true, text: { ar: 'الملفات محمية، والاستعلام لسه بيفضح البيانات.', en: 'The files are protected, and the query still exposes the data.' } };
        state = [{ k: 'tablespace', v: 'encrypted' }, { k: 'query_result', v: '1000 plain rows' }, { k: 'pii_exposed', v: 'yes' }];
        metrics = { rows: '1000', pii: 'all', code: 'exposed' };
      } else {
        lines.push({ k: 'log', t: 'national_id and phone stored as ciphertext  ·  query returns base64 blobs' });
        lines.push({ k: 'res', t: 'stolen credential reads ciphertext only  ·  decryption needs the app key service' });
        verdict = { ok: false, text: { ar: 'الحساب المسروق قرا نصًا مشفّرًا بلا معنى.', en: 'The stolen account read ciphertext with no meaning.' } };
        state = [{ k: 'fields', v: 'encrypted in the app' }, { k: 'query_result', v: 'ciphertext' }, { k: 'decrypt', v: 'needs key service' }];
        metrics = { rows: '1000', pii: 'none', code: 'protected' };
      }
    } else {
      lines.push({ k: 'log', t: 'fields  national_id, phone, address encrypted with AES-256-GCM in the application' });
      lines.push({ k: 'log', t: 'index  blind index (HMAC) for exact lookup  ·  no plaintext index' });
      lines.push({ k: 'log', t: 'key  in the key service, app role only  ·  decrypt logged per request' });
      lines.push({ k: 'res   stolen DB credential: 1000 rows, 0 readable PII  ·  attempt to query plaintext columns fails' });
      lines.push({ k: 'siem   decrypt volume above baseline → alert  ·  query on plaintext columns → blocked' });
      verdict = { ok: false, text: { ar: 'الحقول مشفرة، والفهرسة آمنة، والقراءة مسجّلة.', en: 'Fields are encrypted, indexing is safe, and reads are logged.' } };
      state = [
        { k: 'encryption', v: 'AES-256-GCM per field' },
        { k: 'index', v: 'blind index (HMAC)' },
        { k: 'key', v: 'separate key service' },
        { k: 'pii_exposed', v: 'none' }
      ];
      metrics = { rows: '1000', pii: 'none', code: 'sealed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

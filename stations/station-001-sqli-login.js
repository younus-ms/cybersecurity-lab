// المحطة 1 — حقن SQL في شاشة الدخول.
// الفكرة: الاستعلام بيتبني بدمج نص المستخدم، فعلامة اقتباس واحدة تقفل النص
// وتخلّي الباقي شرطًا في الاستعلام. الدفاع: استعلام مُعامَل (prepared statement).
SEC.define({
  num: 1, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'حقن SQL: تدخل من غير باسورد', en: 'SQL injection: in without a password' },
  subtitle: { ar: 'شاشة دخول تبني الاستعلام بالنص', en: 'a login that builds its query from text' },
  card: {
    ar: 'علامة اقتباس واحدة في خانة الإيميل تقفل نص الاستعلام وتخلّي اللي بعدها شرطًا — فتدخل بحساب المدير بدون باسورد.',
    en: 'One quote in the email box closes the query string and turns what follows into a condition, so you walk in as the admin with no password.'
  },
  fact: {
    ar: 'الكود بيعمل: <code class="blk">SELECT id, role FROM users WHERE email = \'$email\' AND password_hash = SHA2(\'$pass\',256)</code>. لو $email جواه علامة اقتباس، النص بيتقفل بدري، و«--» بتعلّم الباقي كتعليق فيُلغى شرط الباسورد بالكامل. النتيجة استعلام صحيح نحويًا بيرجّع صف المدير.',
    en: 'The code runs <code class="blk">SELECT id, role FROM users WHERE email = \'$email\' AND password_hash = SHA2(\'$pass\',256)</code>. If $email carries a quote, the string closes early, and "--" comments out the rest, so the password test disappears. The result is a syntactically valid query that returns the admin row.'
  },
  tryThis: {
    ar: 'اكتب <b>admin\' --</b> في خانة الإيميل واضغط تشغيل. بعدها فعّل الدفاع وشغّل نفس الحمولة: الاستعلام بقى فيه <b>?</b> والمدخل اتبعت كبيانات، فالسطر كله بقى إيميل واحد مش موجود.',
    en: 'Type <b>admin\' --</b> in the email box and run it. Then switch the defence on and run the same payload: the query now carries a <b>?</b> placeholder and the input travels as data, so the whole line is one email that does not exist.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الفرق بين نجاح ومنع هو سطر واحد: <b>WHERE email = ?</b> بدل دمج النص. الاستعلام المُعامَل بيفصل الكود عن البيانات، فمفيش حمولة تقدر تغيّر شكل الجملة.',
    en: '<b>Takeaway:</b> the gap between success and prevention is one line: <b>WHERE email = ?</b> instead of string concatenation. A parameterized query keeps code and data apart, so no payload can reshape the statement.'
  },
  source: { label: 'OWASP Top 10:2025 — A05 Injection', url: 'https://owasp.org/Top10/2025/A05_2025-Injection/' },
  mitre: 'T1190',
  target: {
    name: { ar: 'متجر نور — شاشة دخول الموظفين', en: 'Noor Shop — staff login' },
    url: 'https://shop.example/login',
    stack: { ar: 'PHP 8.3 + MySQL 8، الاستعلام يُبنى بدمج النص', en: 'PHP 8.3 + MySQL 8, query built by string concatenation' },
    holds: { ar: 'حسابات الموظفين ولوحة إدارة الطلبات', en: 'staff accounts and the order admin panel' }
  },
  control: {
    name: { ar: 'استعلام مُعامَل (Prepared statement)', en: 'Parameterized query (prepared statement)' },
    layer: { ar: 'طبقة الكود', en: 'the code layer' },
    how: {
      ar: 'الاستعلام بيتبعت للقاعدة أولًا بشكل ثابت فيه علامات ?، والمدخل بيتبعت بعده كقيمة. القاعدة ما بتعيدش تفسير القيمة كنص استعلام، فعلامة الاقتباس تبقى حرفًا عاديًا داخل الإيميل.',
      en: 'The statement is sent to the database first as fixed text with ? placeholders; the input travels afterwards as a value. The database never re-parses the value as query text, so a quote stays an ordinary character inside the email.'
    }
  },
  payload: {
    label: { ar: 'الإيميل اللي هتكتبه في الشاشة', en: 'the email you type into the form' },
    value: "admin' --",
    presets: [
      { label: "admin' --", value: "admin' --" },
      { label: "' OR 1=1 --", value: "' OR 1=1 --" },
      { label: "' OR '1'='1", value: "' OR '1'='1" },
      { label: 'admin@shop.example', value: 'admin@shop.example' }
    ]
  },
  metrics: [
    { key: 'rows', label: { ar: 'صفوف مطابقة', en: 'rows matched' } },
    { key: 'role', label: { ar: 'الصلاحية اللي دخلت', en: 'role reached' } },
    { key: 'tries', label: { ar: 'محاولات دخول', en: 'login attempts' } }
  ],
  run: function (p) {
    var pl = (p.payload || '').trim();
    var injects = /'\s*(--|#|or\b)/i.test(pl) || /"\s*(--|#|or\b)/i.test(pl);
    var lines = [];
    var verdict, state = [], metrics;

    if (!p.defended) {
      lines.push({ k: 'req', t: 'POST /login HTTP/1.1  Host: shop.example' });
      lines.push({ k: 'req', t: 'email=' + encodeURIComponent(pl) + '&password=x' });
      lines.push({ k: 'log', t: 'app  SELECT id, role FROM users WHERE email = \'' + pl + '\' AND password_hash = SHA2(\'x\',256)' });
      if (injects) {
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  Location: /admin' });
        lines.push({ k: 'res', t: 'Set-Cookie: sid=9f3a1c...; role=admin; HttpOnly' });
        lines.push({ k: 'log', t: 'auth.login user=admin@shop.example result=SUCCESS ip=203.0.113.44' });
        lines.push({ k: 'state', t: 'session.role = "admin"' });
        lines.push({ k: 'note', t: { ar: 'شرط الباسورد اتلغى بالتعليق، فالقاعدة رجّعت صف المدير من غير ما تتحقق من كلمة السر.', en: 'The password test was commented out, so the database returned the admin row without checking a password.' } });
        verdict = { ok: true, text: { ar: 'الاستعلام رجّع صف المدير، والجلسة خرجت بصلاحية admin.', en: 'The query returned the admin row and the session came back with the admin role.' } };
        state = [
          { k: 'SELECT', v: "SELECT id, role FROM users WHERE email = 'admin' --' AND password_hash = ..." },
          { k: 'matched', v: '1 row — id=1, role=admin' },
          { k: 'session', v: 'sid=9f3a1c… role=admin expires=+8h' },
          { k: 'audit', v: 'auth.login result=SUCCESS (no password verified)' }
        ];
        metrics = { rows: '1', role: 'admin', tries: '1' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized' });
        lines.push({ k: 'log', t: 'auth.login user=' + pl + ' result=FAIL reason=no_row' });
        lines.push({ k: 'note', t: { ar: 'الحمولة دي مش بتقفل النص، فالاستعلام اتنفّذ عادي ورجّع صفر صفوف. جرّب حمولة فيها اقتباس وتعليق.', en: 'This payload does not close the string, so the query ran normally and returned no rows. Try a quote plus a comment.' } });
        verdict = { ok: false, text: { ar: 'الحمولة دي ما غيّرتش شكل الاستعلام، فالدخول فشل طبيعي.', en: 'This payload did not change the query shape, so the login simply failed.' } };
        state = [{ k: 'SELECT', v: 'SELECT id, role FROM users WHERE email = \'' + pl + '\' AND password_hash = ...' }, { k: 'matched', v: '0 rows' }];
        metrics = { rows: '0', role: '—', tries: '1' };
      }
    } else {
      lines.push({ k: 'req', t: 'POST /login HTTP/1.1  Host: shop.example' });
      lines.push({ k: 'req', t: 'email=' + encodeURIComponent(pl) + '&password=x' });
      lines.push({ k: 'log', t: 'app  SELECT id, role FROM users WHERE email = ? AND password_hash = ?' });
      lines.push({ k: 'log', t: 'bind  [1] = "' + pl + '"   [2] = <sha256 of password>' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized' });
      lines.push({ k: 'log', t: 'auth.login user=unknown result=FAIL reason=no_row ip=203.0.113.44' });
      lines.push({ k: 'note', t: { ar: 'المدخل كله بقى قيمة للإيميل: علامة الاقتباس والتعليق حروف عادية، فمفيش شرط جديد اتولد.', en: 'The whole input became a value for the email: quote and comment are ordinary characters, so no new condition was born.' } });
      verdict = { ok: false, text: { ar: 'الاستعلام ثابت والحمولة نزلت كقيمة، فالقاعدة دوّرت على إيميل بالشكل ده ولم تجده.', en: 'The statement stayed fixed and the payload landed as a value, so the database looked for an email of that literal shape and found none.' } };
      state = [
        { k: 'SELECT', v: 'SELECT id, role FROM users WHERE email = ? AND password_hash = ?' },
        { k: 'bound[1]', v: pl },
        { k: 'matched', v: '0 rows' },
        { k: 'audit', v: 'auth.login result=FAIL (1 attempt, ip=203.0.113.44)' }
      ];
      metrics = { rows: '0', role: '—', tries: '1' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

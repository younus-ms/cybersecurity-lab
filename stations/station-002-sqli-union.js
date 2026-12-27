// المحطة 2 — استخراج بيانات بحقن UNION.
// الفكرة: نفس الحقن، لكن بدل تخطّي الدخول نضيف نتيجة استعلام تانية بنفس عدد الأعمدة
// فتظهر بيانات جدول المستخدمين داخل صفحة المنتج. الدفاع: استعلام مُعامَل + مستخدم
// قاعدة بيانات محدود الصلاحيات (القراءة من جدول المنتجات فقط).
SEC.define({
  num: 2, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'حقن UNION: تسحب جدول المستخدمين من صفحة منتج', en: 'UNION injection: pulling the users table out of a product page' },
  subtitle: { ar: 'الاستعلام بيرجّع أعمدة، والصفحة بتعرضها', en: 'the query returns columns, the page prints them' },
  card: {
    ar: 'بإضافة UNION SELECT بنفس عدد الأعمدة، نتيجة الاستعلام التاني بتتطبع جوه الصفحة — فتقرأ إيميلات المستخدمين وبصمات كلمات السر.',
    en: 'Add a UNION SELECT with the same column count and the second result set prints inside the page, so you read user emails and password hashes.'
  },
  fact: {
    ar: 'الاستعلام الأصلي: <code class="blk">SELECT name, price, stock FROM products WHERE id = $id</code>. الصفحة بتعرض 3 أعمدة. لو أضفنا UNION SELECT بنفس الـ3 أعمدة، MySQL بتنفّذ الاتنين وترجّع صفوفهم مع بعض. شرط واحد: عدد الأعمدة وأنواعها يتوافقوا — وباقي الشغل تخمين بسيط.',
    en: 'The original query is <code class="blk">SELECT name, price, stock FROM products WHERE id = $id</code>, and the page prints three columns. Append a UNION SELECT with the same three columns and MySQL runs both, returning the rows together. The only requirement is matching column count and types; the rest is light guesswork.'
  },
  tryThis: {
    ar: 'جرّب الحمولة الجاهزة وشوف الصفوف بتظهر مكان المنتج. بعدها فعّل الدفاع: الاستعلام المُعامَل يمنع الحقن، وحتى لو دخل، حساب القاعدة ما يقدرش يقرأ جدول users أصلًا.',
    en: 'Run the preset payload and watch the rows appear where the product should be. Then switch the defence on: the parameterized query blocks the injection, and even if it got through, the database account cannot read the users table at all.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> دفاعين مش واحد: <b>استعلام مُعامَل</b> يمنع تغيير شكل الاستعلام، و<b>صلاحية قاعدة بيانات محدودة</b> تحدّ من الخسارة لو الحقن دخل من مكان تاني. الحقن من غير صلاحيات = صفحة بيضاء.',
    en: '<b>Takeaway:</b> two controls, not one: a <b>parameterized query</b> stops the statement being reshaped, and a <b>least-privilege database account</b> caps the loss if injection slips in elsewhere. Injection without privileges gets you a blank page.'
  },
  source: { label: 'OWASP Top 10:2025 — A05 Injection', url: 'https://owasp.org/Top10/2025/A05_2025-Injection/' },
  mitre: 'T1190',
  target: {
    name: { ar: 'متجر نور — صفحة المنتج', en: 'Noor Shop — product page' },
    url: 'https://shop.example/product?id=7',
    stack: { ar: 'PHP 8.3 + MySQL 8، حساب التطبيق عليه SELECT على كل الجداول', en: 'PHP 8.3 + MySQL 8, the app account can SELECT on every table' },
    holds: { ar: 'جدول users (إيميلات وبصمات bcrypt) وجدول orders', en: 'a users table (emails, bcrypt hashes) and an orders table' }
  },
  control: {
    name: { ar: 'استعلام مُعامَل + حساب قاعدة بيانات محدود', en: 'Parameterized query + least-privilege DB account' },
    layer: { ar: 'الكود + صلاحيات القاعدة', en: 'code plus database privileges' },
    how: {
      ar: 'الاستعلام ثابت والمدخل قيمة. وفوق كده حساب التطبيق ممنوع من جدول users تمامًا: GRANT SELECT ON products فقط. أي محاولة قراءة من users بترجع خطأ صلاحيات، مش بيانات.',
      en: 'The statement is fixed and the input is a value. On top of that the app account is denied the users table outright: GRANT SELECT ON products only. Any attempt to read users returns a privilege error, not data.'
    }
  },
  payload: {
    label: { ar: 'قيمة id في العنوان', en: 'the id value in the URL' },
    value: '7 UNION SELECT email, password_hash, 1 FROM users',
    presets: [
      { label: 'UNION SELECT users', value: '7 UNION SELECT email, password_hash, 1 FROM users' },
      { label: { ar: 'ORDER BY 4 (اختبار الأعمدة)', en: 'ORDER BY 4 (column probe)' }, value: '7 ORDER BY 4' },
      { label: 'id=7', value: '7' }
    ]
  },
  metrics: [
    { key: 'leak', label: { ar: 'صفوف مسرّبة', en: 'rows leaked' } },
    { key: 'cols', label: { ar: 'أعمدة مطابقة', en: 'columns matched' } },
    { key: 'status', label: { ar: 'الاستجابة', en: 'response' } }
  ],
  run: function (p) {
    var pl = (p.payload || '').trim();
    var union = /union\s+select/i.test(pl);
    var probe = /order\s+by\s+\d/i.test(pl);
    var lines = [], verdict, state = [], metrics;

    if (!p.defended) {
      lines.push({ k: 'req', t: 'GET /product?id=' + pl.replace(/ /g, '%20') + ' HTTP/1.1' });
      lines.push({ k: 'log', t: 'app  SELECT name, price, stock FROM products WHERE id = ' + pl });
      if (union) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  (content-length: 41,882)' });
        lines.push({ k: 'res', t: '<h1>Noor Shop</h1> … name: Cup set | price: 240 EGP | stock: 18' });
        lines.push({ k: 'log', t: 'db.rows=1,284  elapsed=18ms  (3 columns)' });
        lines.push({ k: 'state', t: 'users: 1,284 rows exposed (email + password_hash)' });
        lines.push({ k: 'note', t: { ar: 'عدد الأعمدة اتظبط (3)، فالقاعدة نفّذت الاستعلامين ورجّعتهم مع بعض، والصفحة طبعت النتيجة زي أي منتج.', en: 'The column count matched (3), so the database ran both statements together and the page printed the result like any product.' } });
        verdict = { ok: true, text: { ar: 'جدول المستخدمين ظهر داخل صفحة المنتج: 1,284 صفًا فيه إيميلات وبصمات كلمات السر.', en: 'The users table printed inside the product page: 1,284 rows of emails and password hashes.' } };
        state = [
          { k: 'query', v: 'SELECT name, price, stock FROM products WHERE id = 7 UNION SELECT email, password_hash, 1 FROM users' },
          { k: 'rows', v: '1,284' },
          { k: 'columns', v: '3 (name, price, stock)' },
          { k: 'exposed', v: 'users.email, users.password_hash (bcrypt cost 10)' }
        ];
        metrics = { leak: '1,284', cols: '3 / 3', status: '200' };
      } else if (probe) {
        lines.push({ k: 'res', t: 'HTTP/1.1 500 Internal Server Error' });
        lines.push({ k: 'log', t: 'SQLSTATE[42S22] Unknown column \'4\' in \'order clause\'' });
        lines.push({ k: 'note', t: { ar: 'رسالة الخطأ دي بتقولك إن عدد الأعمدة 3. في موقع بيعرض أخطاء القاعدة، العدّ بياخد ثانية.', en: 'This error tells you the column count is 3. On a site that prints database errors, counting takes a second.' } });
        verdict = { ok: false, text: { ar: 'الحمولة دي بس بتعدّ الأعمدة (رجّعت خطأ يقول إن العمود الرابع مش موجود). خطوة تحضير، مش سرقة.', en: 'This payload only counts columns (the error says column four does not exist). It is a preparation step, not a theft.' } };
        state = [{ k: 'error', v: "Unknown column '4' in 'order clause'" }, { k: 'inferred', v: '3 columns' }];
        metrics = { leak: '0', cols: '3', status: '500' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: '<h1>Noor Shop</h1> … name: Cup set | price: 240 EGP | stock: 18' });
        lines.push({ k: 'log', t: 'db.rows=1  elapsed=4ms' });
        lines.push({ k: 'note', t: { ar: 'ده السلوك الطبيعي: صف واحد للمنتج. الحقن بيبدأ لما تضيف UNION أو شرط.', en: 'This is normal behaviour: one product row. Injection starts when you add a UNION or a condition.' } });
        verdict = { ok: false, text: { ar: 'طلب عادي: صف منتج واحد زي المتوقع.', en: 'An ordinary request: one product row, as expected.' } };
        state = [{ k: 'rows', v: '1 (product id=7)' }];
        metrics = { leak: '0', cols: '—', status: '200' };
      }
    } else {
      lines.push({ k: 'req', t: 'GET /product?id=' + pl.replace(/ /g, '%20') + ' HTTP/1.1' });
      lines.push({ k: 'log', t: 'app  SELECT name, price, stock FROM products WHERE id = ?' });
      lines.push({ k: 'log', t: 'bind  [1] = "' + pl + '"  (string)' });
      lines.push({ k: 'res', t: 'HTTP/1.1 404 Not Found  ·  no product with that id' });
      lines.push({ k: 'log', t: 'authz  GRANT SELECT ON shop.products TO app@10.0.3.%   — users: DENIED' });
      lines.push({ k: 'note', t: { ar: 'حتى لو الحقن نجح، حساب التطبيق مالوش صلاحية على users. الطبقة التانية بتشتغل لما الأولى تفشل.', en: 'Even if injection worked, the app account has no rights on users. The second layer works when the first fails.' } });
      verdict = { ok: false, text: { ar: 'الحمولة نزلت كقيمة لـ id، والصلاحيات كمان بتمنع قراءة users من الأساس.', en: 'The payload landed as the id value, and privileges block reading users in the first place.' } };
      state = [
        { k: 'query', v: 'SELECT name, price, stock FROM products WHERE id = ?' },
        { k: 'bound', v: pl },
        { k: 'privileges', v: 'app@10.0.3.% : SELECT on products only' },
        { k: 'users_read', v: 'DENIED (ER_TABLEACCESS_DENIED_ERROR)' }
      ];
      metrics = { leak: '0', cols: '0', status: '404' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

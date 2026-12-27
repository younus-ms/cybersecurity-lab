// المحطة 3 — حقن أعمى بالوقت (time-based blind).
// الفكرة: الصفحة ما بترجّعش بيانات ولا أخطاء، فالمهاجم يسأل «صح/غلط» بالسؤال
// عن الوقت: لو الشرط صح، القاعدة تستنى 5 ثواني. الحقيقة بتتسرّب من فرق التوقيت.
// الدفاع: استعلام مُعامَل + حد أقصى لزمن تنفيذ الاستعلام (statement timeout).
SEC.define({
  num: 3, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'الحقن الأعمى: تسأل صح/غلط بالساعة', en: 'Blind injection: asking true or false with a stopwatch' },
  subtitle: { ar: 'مفيش بيانات في الرد، بس فيه فرق 5 ثواني', en: 'no data in the reply, only a five-second gap' },
  card: {
    ar: 'صفحة ما بتعرضش أخطاء ولا بيانات. المهاجم يسأل سؤالًا واحدًا كل مرة ويراقب زمن الرد: بطيء = صح، سريع = غلط. كده يقرأ حرفًا حرفًا.',
    en: 'The page shows no errors and no data. The attacker asks one question at a time and watches the response time: slow means true, fast means false. That reads the data one character at a time.'
  },
  fact: {
    ar: 'الحقن مش لازم يرجّع صفوف. شرط زي <code class="blk">AND IF(SUBSTRING(version(),1,1)=\'8\',SLEEP(5),0)</code> بيخلي القاعدة تستنى 5 ثواني لو أول حرف في نسخة القاعدة هو 8. الفرق بين 0.02 ثانية و5.02 ثانية إشارة كاملة. متوسط ما تحتاجه لاستخراج حرف واحد بالبحث الثنائي: 7 طلبات.',
    en: 'Injection does not have to return rows. A condition such as <code class="blk">AND IF(SUBSTRING(version(),1,1)=\'8\',SLEEP(5),0)</code> makes the database wait five seconds when the first character of the version is 8. The gap between 0.02 s and 5.02 s is a complete signal. Extracting one character by binary search takes about seven requests.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف الزمن قفز من 0.02 لـ 5.02 ثانية. بعدها فعّل الدفاع: الاستعلام المُعامَل يشيل الحقن، وحد الزمن يقتل أي استعلام بطيء قبل ما يبقى إشارة.',
    en: 'Run the payload and watch the time jump from 0.02 s to 5.02 s. Then switch the defence on: the parameterized query removes the injection, and the statement timeout kills any slow query before it can become a signal.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الصفحة اللي «مش بتقول حاجة» لسه بتقول: الوقت نفسه قناة تسريب. <b>حد زمن للاستعلام</b> يقصّ القناة دي حتى لو الحقن موجود.',
    en: '<b>Takeaway:</b> a page that "says nothing" still says something: time itself is a leak channel. A <b>statement timeout</b> cuts that channel even when injection exists.'
  },
  source: { label: 'OWASP WSTG — Testing for SQL Injection (WSTG-INPV-05)', url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection' },
  mitre: 'T1190',
  target: {
    name: { ar: 'متجر نور — فحص حالة الطلب', en: 'Noor Shop — order status check' },
    url: 'https://shop.example/status?order=1002',
    stack: { ar: 'PHP 8.3 + MySQL 8، الرد ثابت «تم الاستلام»', en: 'PHP 8.3 + MySQL 8, the reply is a fixed "received"' },
    holds: { ar: 'أرقام الطلبات وحالة كل طلب', en: 'order numbers and their status' }
  },
  control: {
    name: { ar: 'استعلام مُعامَل + حد زمن للاستعلام', en: 'Parameterized query + statement timeout' },
    layer: { ar: 'الكود + إعدادات القاعدة', en: 'code plus database settings' },
    how: {
      ar: 'المُعامل يمنع الشرط من الأساس. وحد الزمن (2 ثانية) يمنع أي استعلام من إنه يبقى «بطيء عمدًا»، فأي حمولة بتخلي القاعدة تستنى بترجع خطأ بدل إشارة.',
      en: 'The placeholder stops the condition at the root, and a two-second timeout stops any query from becoming deliberately slow, so a payload that makes the database wait returns an error instead of a signal.'
    }
  },
  payload: {
    label: { ar: 'قيمة order في العنوان', en: 'the order value in the URL' },
    value: "1002 AND IF(SUBSTRING(version(),1,1)='8',SLEEP(5),0)",
    presets: [
      { label: 'SLEEP(5)', value: "1002 AND IF(SUBSTRING(version(),1,1)='8',SLEEP(5),0)" },
      { label: { ar: 'SLEEP(5) خاطئة', en: 'SLEEP(5), false' }, value: "1002 AND IF(SUBSTRING(version(),1,1)='9',SLEEP(5),0)" },
      { label: 'order=1002', value: '1002' }
    ]
  },
  metrics: [
    { key: 'time', label: { ar: 'زمن الرد', en: 'response time' }, unit: { ar: 'ث', en: 's' } },
    { key: 'signal', label: { ar: 'الإشارة', en: 'signal' } },
    { key: 'perchar', label: { ar: 'طلبات/حرف', en: 'requests per char' } }
  ],
  run: function (p) {
    var pl = (p.payload || '').trim();
    var sleepTrue = /sleep\s*\(\s*5\s*\)/i.test(pl) && /'8'/.test(pl);
    var sleepFalse = /sleep\s*\(\s*5\s*\)/i.test(pl) && !/'8'/.test(pl);
    var lines = [], verdict, state = [], metrics;

    if (!p.defended) {
      lines.push({ k: 'req', t: 'GET /status?order=' + pl.replace(/ /g, '%20') + ' HTTP/1.1' });
      lines.push({ k: 'log', t: 'app  SELECT status FROM orders WHERE id = ' + pl });
      if (sleepTrue) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  (5,018 ms)' });
        lines.push({ k: 'res', t: 'Your order was received. — byte-for-byte identical' });
        lines.push({ k: 'log', t: 'db.slow_query 5,002ms  rows=1' });
        lines.push({ k: 'note', t: { ar: 'الرد متطابق تمامًا مع الطلب العادي. الفرق الوحيد 5 ثواني — وده كل اللي المهاجم محتاجه.', en: 'The reply is identical to an ordinary request. The only difference is five seconds, and that is all the attacker needs.' } });
        verdict = { ok: true, text: { ar: 'الاستجابة اتأخرت 5 ثواني: معناها الشرط صح، وأول حرف في نسخة القاعدة 8.', en: 'The response arrived five seconds late: the condition was true, so the first character of the database version is 8.' } };
        state = [
          { k: 'payload', v: pl },
          { k: 'response_time', v: '5,018 ms (baseline 18 ms)' },
          { k: 'inferred', v: "SUBSTRING(version(),1,1) = '8' → MySQL 8.x" },
          { k: 'bytes_leaked', v: '1 bit per request' }
        ];
        metrics = { time: '5.02', signal: '✔', perchar: '7' };
      } else if (sleepFalse) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  (19 ms)' });
        lines.push({ k: 'log', t: 'db.query 19ms  rows=1' });
        lines.push({ k: 'note', t: { ar: 'نفس الحمولة بشرط غلط: الرد رجع سريع. الفرق بين الحالتين هو بت واحد من المعلومات.', en: 'The same payload with a false condition: the reply came back fast. The difference between the two states is one bit of information.' } });
        verdict = { ok: true, text: { ar: 'رد سريع = الشرط غلط. برضه إشارة: المهاجم اتعلم إن الحرف مش 8.', en: 'A fast reply means the condition was false. Still a signal: the attacker learned the character is not 8.' } };
        state = [{ k: 'payload', v: pl }, { k: 'response_time', v: '19 ms' }, { k: 'inferred', v: "version() does not start with '8'" }];
        metrics = { time: '0.02', signal: '✘', perchar: '7' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  (18 ms)' });
        lines.push({ k: 'res', t: 'Your order was received.' });
        lines.push({ k: 'log', t: 'db.query 18ms rows=1' });
        lines.push({ k: 'note', t: { ar: 'ده الطلب الطبيعي. حمولة SLEEP هي اللي بتحوّل الزمن لإشارة.', en: 'This is the ordinary request. The SLEEP payload is what turns time into a signal.' } });
        verdict = { ok: false, text: { ar: 'طلب عادي بدون شرط: زمن قياسي.', en: 'An ordinary request with no condition: baseline timing.' } };
        state = [{ k: 'response_time', v: '18 ms' }];
        metrics = { time: '0.02', signal: '—', perchar: '7' };
      }
    } else {
      lines.push({ k: 'req', t: 'GET /status?order=' + pl.replace(/ /g, '%20') + ' HTTP/1.1' });
      lines.push({ k: 'log', t: 'app  SELECT status FROM orders WHERE id = ?' });
      lines.push({ k: 'log', t: 'bind  [1] = "' + pl + '"' });
      lines.push({ k: 'res', t: 'HTTP/1.1 404 Not Found  (16 ms)' });
      lines.push({ k: 'log', t: 'db.max_statement_time=2s  — any statement over 2 s is killed (ER_QUERY_TIMEOUT)' });
      lines.push({ k: 'note', t: { ar: 'مفيش فرق زمني يتقرأ: الحمولة قيمة نصية، والاستعلام اللي بيبطأ بيتقتل قبل ما يبقى إشارة.', en: 'There is no timing to read: the payload is a text value, and any query that slows down is killed before it becomes a signal.' } });
      verdict = { ok: false, text: { ar: 'لا حقن ولا إشارة زمنية: الاستعلام ثابت وحد الزمن 2 ثانية.', en: 'No injection and no timing signal: fixed statement, two-second timeout.' } };
      state = [
        { k: 'query', v: 'SELECT status FROM orders WHERE id = ?' },
        { k: 'bound', v: pl },
        { k: 'timeout', v: 'max_statement_time = 2 s' },
        { k: 'response_time', v: '16 ms (constant)' }
      ];
      metrics = { time: '0.02', signal: '✘', perchar: '—' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

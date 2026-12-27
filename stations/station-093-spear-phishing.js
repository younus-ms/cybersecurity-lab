// المحطة 93 — تصيّد مستهدف: الرسالة اللي مكتوبة لك أنت.
// الفكرة: التصيّد المستهدف بيستخدم معلومات عنك (دورك، مشروعك، مديرك) عشان يبقى مقنعًا.
// المحطة بتوريك الرسالة العامة والرسالة المستهدفة، وإزاي التحقق خارج البريد بيفرّقهم.
SEC.define({
  num: 93, cat: 'human', icon: SEC.ICON.human,
  title: { ar: 'تصيّد مستهدف: الرسالة المكتوبة لك أنت', en: 'Spear phishing: the message written for you' },
  subtitle: { ar: 'سياق حقيقي، طلب صغير', en: 'Real context, a small ask' },
  card: {
    ar: 'الرسالة العامة بتطلب منك تدوس رابط. الرسالة المستهدفة بتقول اسم مشروعك ومديرك وبتطلب شيئًا صغيرًا ومقنعًا — وده اللي بيخليها تنجح.',
    en: 'A generic message asks you to click. A targeted one names your project and your manager and asks for something small and plausible, which is why it works.'
  },
  fact: {
    ar: 'التصيّد المستهدف بيتبني من <b>معلومات عامة</b> (الملف المهني، إعلانات الوظائف، المؤتمرات) ومن <b>تفاصيل داخلية</b> اتسرّبت. وعلاماته: <b>طلب صغير</b>، <b>ضغط زمني</b>، <b>قناة غير معتادة</b>، و<b>عنوان أو نطاق قريب</b>. والتحقق: قناة تانية (مكالمة أو رسالة داخل النظام)، وفحص الرابط قبل فتحه.',
    en: 'Spear phishing is built from <b>public information</b> (professional profile, job ads, conferences) and <b>leaked internal detail</b>. Its signs: <b>a small ask</b>, <b>time pressure</b>, <b>an unusual channel</b>, and <b>a near-miss domain</b>. The check: another channel (a call, an internal message) and inspecting the link before opening it.'
  },
  tryThis: {
    ar: 'قارن الرسالتين وشوف مين بيلاحظ. بعدها فعّل الدفاع: تحقق خارج البريد وفحص الروابط.',
    en: 'Compare the two messages and see who notices. Then switch the defence on: out-of-band verification and link inspection.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التصيّد المستهدف بيكسب بالسياق، لا بالتهديد. <b>تحقق بقناة تانية + فحص الرابط</b> هو اللي بيمنعه.',
    en: '<b>Takeaway:</b> spear phishing wins with context, not threats. <b>Verification on another channel + link inspection</b> is what stops it.'
  },
  source: { label: 'MITRE ATT&CK T1566.002 — Spearphishing Link', url: 'https://attack.mitre.org/techniques/T1566/002/' },
  mitre: 'T1566.002',
  target: {
    name: { ar: 'بريد موظف — رسالة واحدة', en: 'An employee inbox — one message' },
    url: 'mail://m.salem@acme.example',
    stack: { ar: 'بريد مع فحص تلقائي أساسي', en: 'mail with basic automated filtering' },
    holds: { ar: 'بيانات الدخول والملفات', en: 'credentials and files' }
  },
  control: {
    name: { ar: 'تحقق خارج البريد وفحص روابط', en: 'Out-of-band verification and link inspection' },
    layer: { ar: 'طبقة البشر', en: 'the human layer' },
    how: {
      ar: 'تدريب على التحقق بقناة تانية، إعادة كتابة الروابط وفحصها قبل الفتح، تنبيه على النطاقات المشابهة، ومصادقة بريد صارمة (DMARC reject) — والقرار بيتاخد بسياسة لا بمزاج.',
      en: 'Training on out-of-band verification, link rewriting and inspection before opening, alerts on lookalike domains, and strict mail authentication (DMARC reject), with the decision set by policy rather than mood.'
    }
  },
  payload: {
    label: { ar: 'نوع الرسالة', en: 'message type' },
    value: 'رسالة مستهدفة',
    presets: [
      { label: { ar: 'رسالة عامة', en: 'generic message' }, value: 'رسالة عامة' },
      { label: { ar: 'رسالة مستهدفة', en: 'targeted message' }, value: 'رسالة مستهدفة' },
      { label: { ar: 'تحقق خارج البريد', en: 'out-of-band check' }, value: 'تحقق خارج البريد' }
    ]
  },
  metrics: [
    { key: 'clicks', label: { ar: 'نقرات', en: 'clicks' } },
    { key: 'creds', label: { ar: 'بيانات مسروقة', en: 'creds stolen' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var generic = /عامة/.test(t), target = /مستهدفة/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'campaign  40 recipients  ·  message: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (generic) {
        lines.push({ k: 'log', t: 'subject  "Your account will be suspended"  ·  sender  no-reply@acme-secure-login.example' });
        lines.push({ k: 'res', t: 'clicks 6 of 40  ·  credentials entered 4  ·  most users recognised the pattern' });
        verdict = { ok: true, text: { ar: 'رسالة عامة: 4 من 40 وقعوا — نسبة متوقعة.', en: 'A generic message: 4 of 40 fell for it, an expected rate.' } };
        state = [{ k: 'clicks', v: '6' }, { k: 'creds', v: '4' }, { k: 'reported', v: '11' }];
        metrics = { clicks: '6/40', creds: '4', code: 'partial' };
      } else if (target) {
        lines.push({ k: 'log', t: 'subject  "Re: Q4 pricing model - one number to confirm"' });
        lines.push({ k: 'log', t: 'body  names the project, the manager and the last meeting  ·  asks to open a shared sheet' });
        lines.push({ k: 'res', t: 'clicks 17 of 40  ·  credentials 14  ·  reported by 2' });
        lines.push({ k: 'note', t: { ar: 'المعلومات كانت صحيحة كلها. اللي غلط حاجة واحدة: الرابط.', en: 'All the information was correct. Only one thing was wrong: the link.' } });
        verdict = { ok: true, text: { ar: 'الرسالة المستهدفة ضاعفت الوقوع أربع مرات.', en: 'The targeted message quadrupled the failure rate.' } };
        state = [{ k: 'clicks', v: '17' }, { k: 'creds', v: '14' }, { k: 'reported', v: '2' }, { k: 'link_domain', v: 'acme-sheets.example' }];
        metrics = { clicks: '17/40', creds: '14', code: 'effective' };
      } else {
        lines.push({ k: 'log', t: 'verification  call the sender on the internal directory number' });
        lines.push({ k: 'res', t: 'the sender did not send it  ·  link inspected: acme-sheets.example, 2 days old' });
        verdict = { ok: false, text: { ar: 'التحقق الخارجي كشف الرسالة قبل أي نقر.', en: 'The out-of-band check exposed the message before any click.' } };
        state = [{ k: 'verified', v: 'by phone' }, { k: 'link', v: 'inspected, new domain' }, { k: 'clicked', v: 'no' }];
        metrics = { clicks: '0', creds: '0', code: 'blocked' };
      }
    } else {
      lines.push({ k: 'log', t: 'mail gateway  DMARC reject  ·  lookalike domain flagged  ·  link rewritten for inspection' });
      lines.push({ k: 'log', t: 'user  hovers the link, sees the real domain, reports with one click' });
      lines.push({ k: 'res   0 clicks, 0 credentials  ·  40 reports within an hour  ·  domain blocked for everyone' });
      lines.push({ k: 'siem   same link sent to 200 more inboxes → auto-purged before delivery' });
      verdict = { ok: false, text: { ar: 'الرابط اتفضح قبل النقر، والنطاق اتحجب للجميع.', en: 'The link was exposed before a click, and the domain was blocked for everyone.' } };
      state = [
        { k: 'mail_auth', v: 'DMARC reject' },
        { k: 'link', v: 'rewritten + inspected' },
        { k: 'clicks', v: '0' },
        { k: 'purge', v: '200 messages removed' }
      ];
      metrics = { clicks: '0/40', creds: '0', code: 'neutralised' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

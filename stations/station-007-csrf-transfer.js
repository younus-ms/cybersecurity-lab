// المحطة 7 — CSRF: تحويل من حسابك وأنت مش موجود.
// الفكرة: المتصفح بيبعت كوكي الجلسة مع أي طلب للبنك، حتى لو الطلب جاي من موقع تاني.
// الدفاع: توكن CSRF مربوط بالجلسة + SameSite=Lax على الكوكي.
SEC.define({
  num: 7, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'CSRF: تحويل بنكي من غير ما تلمس حاجة', en: 'CSRF: a bank transfer you never made' },
  subtitle: { ar: 'متصفحك بيبعت الكوكي مع طلب مش بتاعك', en: 'your browser sends the cookie with someone else\'s request' },
  card: {
    ar: 'صفحة مزيفة فيها فورم مخفي بيتبعت لوحده للبنك. المتصفح بيضيف كوكي الجلسة تلقائيًا، فالبنك يشوف طلبًا صحيحًا من العميل الصح — والتحويل يمشي.',
    en: 'A fake page holds a hidden form that submits itself to the bank. The browser attaches the session cookie automatically, so the bank sees a valid request from the right client and the transfer goes through.'
  },
  fact: {
    ar: 'البنك بيتحقق من الكوكي بس، ومفيش توكن في الفورم، والكوكي بدون SameSite. النتيجة: أي موقع يقدر يبعت POST /transfer بأي مبلغ. الحماية مش في المتصفح — لازم يكون الطلب نفسه محتاج حاجة يعرفها الموقع الأصلي بس.',
    en: 'The bank checks only the cookie, the form carries no token, and the cookie has no SameSite. So any site can POST /transfer with any amount. The browser will not protect you here: the request itself must require something only the real site knows.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف الرصيد بينقص. بعدها فعّل الدفاع: الطلب بدون توكن يترفض 403، وكمان الكوكي SameSite=Lax ما بتتبعتش مع POST من موقع تاني.',
    en: 'Run the attack and watch the balance drop. Then switch the defence on: a request without a token is refused with 403, and the SameSite=Lax cookie is not sent on a cross-site POST either.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> CSRF مش ثغرة في المتصفح، هو ثغرة في <b>تصميم الطلب</b>. توكن لكل جلسة + SameSite يخلّوا الطلب محتاج حاجة المهاجم ما يعرفهاش.',
    en: '<b>Takeaway:</b> CSRF is not a browser bug; it is a <b>request-design</b> bug. A per-session token plus SameSite make the request require something the attacker cannot know.'
  },
  source: { label: 'OWASP Cheat Sheet — Cross-Site Request Forgery Prevention', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html' },
  mitre: 'T1185',
  target: {
    name: { ar: 'بنك النيل — صفحة التحويل', en: 'Nile Bank — transfer endpoint' },
    url: 'https://bank.example/transfer',
    stack: { ar: 'POST بفورم عادي، كوكي جلسة بدون SameSite، بدون توكن', en: 'plain form POST, session cookie without SameSite, no token' },
    holds: { ar: 'رصيد العميل وحد التحويل اليومي', en: 'the customer balance and daily transfer limit' }
  },
  control: {
    name: { ar: 'توكن CSRF + SameSite=Lax', en: 'CSRF token + SameSite=Lax' },
    layer: { ar: 'تصميم الطلب والكوكي', en: 'request design and cookie policy' },
    how: {
      ar: 'كل فورم فيه توكن عشوائي مربوط بالجلسة ومش متوقع. الموقع التاني يقدر يبعت فورم، لكن ما يعرفش التوكن. وSameSite=Lax بتمنع الكوكي من إنها تتبعت مع POST جاي من دومين تاني.',
      en: 'Every form carries a random token bound to the session and unguessable. Another site can submit a form but does not know the token. SameSite=Lax stops the cookie being sent on a POST from another domain.'
    }
  },
  payload: {
    label: { ar: 'الصفحة اللي الضحية فتحها', en: 'the page the victim opened' },
    value: 'https://evil.example/prize.html',
    presets: [
      { label: { ar: 'صفحة جذب', en: 'lure page' }, value: 'https://evil.example/prize.html' },
      { label: { ar: 'صفحة البنك نفسها', en: 'the bank page itself' }, value: 'https://bank.example/transfer' }
    ]
  },
  knob: {
    label: { ar: 'المبلغ (جنيه)', en: 'amount (EGP)' },
    min: 500, max: 50000, step: 500, value: 5000,
    format: function (v) { return v.toLocaleString('en-US'); }
  },
  metrics: [
    { key: 'amt', label: { ar: 'المبلغ المحوّل', en: 'amount moved' }, unit: { ar: 'ج', en: 'EGP' } },
    { key: 'bal', label: { ar: 'الرصيد بعدها', en: 'balance after' }, unit: { ar: 'ج', en: 'EGP' } },
    { key: 'chk', label: { ar: 'فحص التوكن', en: 'token check' } }
  ],
  run: function (p) {
    var amt = p.knob == null ? 5000 : p.knob;
    var fromBank = /bank\.example/.test(p.payload || '');
    var lines = [], verdict, state = [], metrics;
    var bal0 = 18400;

    if (fromBank) {
      lines.push({ k: 'note', t: { ar: 'الصفحة دي هي البنك نفسه: الفورم هنا شرعي وفيه توكن، فمفيش هجوم. الهجوم محتاج صفحة تالتة.', en: 'This page is the bank itself: the form is legitimate and carries a token, so there is no attack. An attack needs a third-party page.' } });
      return {
        lines: lines,
        verdict: { ok: false, text: { ar: 'مفيش هجوم: الصفحة الأصلية عندها توكن صحيح.', en: 'No attack: the real page carries a valid token.' } },
        state: [{ k: 'origin', v: 'bank.example (same-origin, token present)' }],
        metrics: { amt: '0', bal: String(bal0), chk: 'ok' }
      };
    }

    if (!p.defended) {
      lines.push({ k: 'req', t: 'GET https://evil.example/prize.html  ← the victim opened the link' });
      lines.push({ k: 'log', t: 'browser  <form action="https://bank.example/transfer" method="POST"> auto-submitted' });
      lines.push({ k: 'req', t: 'POST /transfer  Host: bank.example' });
      lines.push({ k: 'req', t: 'to=EG3800010123456789&amount=' + amt + '  Cookie: sid=a41c9e… (SameSite unset)' });
      lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /transfer/success' });
      lines.push({ k: 'log', t: 'bank.transfer from=EG38…4471 to=EG38…6789 amount=' + amt + ' result=OK channel=web' });
      lines.push({ k: 'state', t: 'balance 18,400 → ' + (bal0 - amt) });
      lines.push({ k: 'note', t: { ar: 'البنك شاف كوكي صحيحة وطلب صحيح: مفيش أي علامة إن الطلب جاي من موقع تاني.', en: 'The bank saw a valid cookie and a valid request: nothing marked it as coming from another site.' } });
      verdict = { ok: true, text: { ar: 'التحويل اتم من غير علم العميل: ' + amt.toLocaleString('en-US') + ' جنيه خرجت من رصيده.', en: 'The transfer completed without the customer\'s knowledge: ' + amt.toLocaleString('en-US') + ' EGP left the account.' } };
      state = [
        { k: 'origin_page', v: 'evil.example/prize.html' },
        { k: 'request', v: 'POST https://bank.example/transfer  to=EG38…6789 amount=' + amt },
        { k: 'cookie_sent', v: 'sid=a41c9e… (SameSite unset → sent cross-site)' },
        { k: 'csrf_token', v: 'none in form' },
        { k: 'balance', v: '18,400 → ' + (bal0 - amt) }
      ];
      metrics = { amt: String(amt), bal: String(bal0 - amt), chk: 'none' };
    } else {
      lines.push({ k: 'req', t: 'GET https://evil.example/prize.html  ← the victim opened the link' });
      lines.push({ k: 'log', t: 'browser  <form …> auto-submitted — but the SameSite=Lax cookie is not sent on a cross-site POST' });
      lines.push({ k: 'req', t: 'POST /transfer  Host: bank.example' });
      lines.push({ k: 'req', t: 'to=EG38…6789&amount=' + amt + '  Cookie: (none — SameSite=Lax)' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  no session' });
      lines.push({ k: 'log', t: 'bank.authz  csrf_token=missing  origin=evil.example  → request refused 403' });
      lines.push({ k: 'state', t: 'balance 18,400 (unchanged)' });
      lines.push({ k: 'note', t: { ar: 'طبقتين اشتغلوا: الكوكي ما اتبعتتش، والتوكن ناقص. أي واحدة فيهم كانت كفاية لوحدها.', en: 'Two layers worked: the cookie was not sent, and the token was missing. Either one alone would have been enough.' } });
      verdict = { ok: false, text: { ar: 'الطلب اترفض قبل ما يوصل لخادم التحويل: لا كوكي ولا توكن.', en: 'The request was refused before reaching the transfer service: no cookie, no token.' } };
      state = [
        { k: 'cookie_sent', v: 'none (SameSite=Lax blocks cross-site POST)' },
        { k: 'csrf_token', v: 'missing → 403' },
        { k: 'response', v: '401 then 403 (csrf_token_invalid)' },
        { k: 'balance', v: '18,400 (unchanged)' }
      ];
      metrics = { amt: '0', bal: String(bal0), chk: 'rejected' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

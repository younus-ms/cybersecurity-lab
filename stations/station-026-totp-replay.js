// المحطة 26 — كود TOTP: الاستخدام المتكرر ونافذة القبول.
// الفكرة: الكود صالح 30 ثانية؛ لو الخادم ما بيسجّلش إنه اتستخدم، نفس الكود بيدخل تاني.
// الدفاع: منع إعادة الاستخدام + نافذة زمنية ضيقة + حد للمحاولات.
SEC.define({
  num: 26, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'كود TOTP: نفس الكود بيدخل مرتين', en: 'A TOTP code that works twice' },
  subtitle: { ar: '30 ثانية ونافذة واسعة', en: 'thirty seconds, a wide window' },
  card: {
    ar: 'الكود بيتغيّر كل 30 ثانية، لكن لو الخادم قبل نفس الكود مرتين، فالمهاجم اللي شافه بيستخدمه تاني. ونافذة ±3 خطوات بتوسّع فرصة التخمين.',
    en: 'The code changes every 30 seconds, but if the server accepts the same code twice, whoever saw it uses it again. A ±3 step window widens the guessing room further.'
  },
  fact: {
    ar: 'TOTP (RFC 6238) بيحسب الكود من السر والوقت: <code>HMAC-SHA1(secret, floor(time/30))</code>. لو الخادم بيقبل ±3 خطوات، عنده 7 أكواد صالحة في أي لحظة، ولو مابيسجّلش المستخدم، الكود الواحد بيدخل مرات. الحد الموصى به: ±1 خطوة، ومنع إعادة الاستخدام، وحد 5 محاولات.',
    en: 'TOTP (RFC 6238) derives the code from the secret and the time: <code>HMAC-SHA1(secret, floor(time/30))</code>. Accepting ±3 steps means seven valid codes at any moment, and without a per-code record one code works repeatedly. The recommended setting: ±1 step, no reuse, five attempts maximum.'
  },
  tryThis: {
    ar: 'شغّل «إعادة استخدام» بنافذة واسعة وشوف الكود بيدخل تاني. بعدها فعّل الدفاع: الكود بيتسجّل كمستخدم، والنافذة ±1، والحد 5 محاولات.',
    en: 'Run the reuse case with a wide window and watch the code work again. Then switch the defence on: the code is recorded as used, the window is ±1, and attempts are capped at five.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> TOTP كود لمرة واحدة — لازم الخادم يضمن ده. <b>نافذة ±1</b> + <b>سجل للأكواد المستخدمة</b> + <b>حد للمحاولات</b>، وإلا المصادقة الثانية بقت قابلة لإعادة التشغيل.',
    en: '<b>Takeaway:</b> TOTP is a one-time code, and the server must enforce that. A <b>±1 window</b>, a <b>record of used codes</b> and an <b>attempt cap</b>, or the second factor becomes replayable.'
  },
  source: { label: 'RFC 6238 — TOTP: Time-Based One-Time Password Algorithm', url: 'https://www.rfc-editor.org/rfc/rfc6238' },
  mitre: 'T1556.006',
  target: {
    name: { ar: 'بوابة الموظفين — مصادقة TOTP', en: 'Staff portal — TOTP verification' },
    url: 'https://staff.example/login/otp',
    stack: { ar: 'تحقق TOTP بنافذة ±3 خطوات، بدون سجل استخدام', en: 'TOTP verification with a ±3 step window and no usage record' },
    holds: { ar: 'الدخول لحساب الموظف بعد كلمة السر', en: 'access to the staff account after the password' }
  },
  control: {
    name: { ar: 'نافذة ±1 + منع إعادة الاستخدام + حد للمحاولات', en: '±1 window + single use + attempt cap' },
    layer: { ar: 'طبقة التحقق', en: 'the verification layer' },
    how: {
      ar: 'الخادم بيقبل الكود الحالي واللي قبله بس (±1)، وبيسجّل آخر خطوة مستخدمة لكل مستخدم، ولو الكود اتحاول تاني بيرفض. و5 محاولات كحد أقصى لكل 15 دقيقة.',
      en: 'The server accepts only the current step and the one before (±1), records the last used step per user, and refuses a code that has already been used. Five attempts per 15 minutes at most.'
    }
  },
  payload: {
    label: { ar: 'الكود المُدخل', en: 'the code entered' },
    value: '847291',
    presets: [
      { label: { ar: 'كود صحيح', en: 'a valid code' }, value: '847291' },
      { label: { ar: 'كود قريب (±2)', en: 'a near code (±2)' }, value: '514003' },
      { label: { ar: 'كود عشوائي', en: 'a random code' }, value: '000137' }
    ]
  },
  choice: {
    label: { ar: 'الخطوة', en: 'the step' },
    options: [
      { label: { ar: 'إدخال الكود', en: 'submit the code' }, value: 'first' },
      { label: { ar: 'إعادة استخدام نفس الكود', en: 'reuse the same code' }, value: 'reuse' }
    ]
  },
  metrics: [
    { key: 'window', label: { ar: 'نافذة القبول', en: 'accept window' } },
    { key: 'reuse', label: { ar: 'إعادة استخدام', en: 'reuse' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var code = (p.payload || '').trim();
    var step = p.choice || 'first';
    var valid = code === '847291';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /login/otp  {"user":"m.salem","code":"' + code + '"}' + (step === 'reuse' ? '   (same code, second time)' : '') });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'totp  window=±3 steps (7 codes valid at this instant)' });
      if (valid) {
        if (step === 'reuse') {
          lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /dashboard   (accepted again)' });
          lines.push({ k: 'log', t: 'totp  code 847291 accepted a second time — no used-code record' });
          lines.push({ k: 'note', t: { ar: 'الكود نفسه اشتغل مرتين. أي حد شافه — لقطة شاشة، تسجيل، أو وسيط — يقدر يدخل بيه في الـ30 ثانية.', en: 'The same code worked twice. Anyone who saw it, in a screenshot, a recording or through a proxy, can use it within the thirty seconds.' } });
          verdict = { ok: true, text: { ar: 'الكود اتعاد استخدامه بنجاح: المصادقة الثانية قابلة لإعادة التشغيل.', en: 'The code was reused successfully: the second factor is replayable.' } };
          state = [
            { k: 'window', v: '±3 steps → 7 valid codes' },
            { k: 'used_codes', v: 'not recorded' },
            { k: 'accepted_twice', v: 'yes (847291)' },
            { k: 'impact', v: 'a code captured by a proxy or a shoulder-surf is reusable' }
          ];
          metrics = { window: '±3', reuse: '✔', code: '302' };
        } else {
          lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /dashboard' });
          lines.push({ k: 'note', t: { ar: 'كود صحيح: دخول عادي. المشكلة مش في الكود، المشكلة إنه قابل للتكرار.', en: 'A valid code: an ordinary sign-in. The code is not the problem; its reusability is.' } });
          verdict = { ok: false, text: { ar: 'كود صحيح: دخول طبيعي. جرّب «إعادة استخدام».', en: 'A valid code: a normal sign-in. Try "reuse the same code".' } };
          state = [{ k: 'window', v: '±3 steps' }, { k: 'accepted', v: 'yes' }];
          metrics = { window: '±3', reuse: '—', code: '302' };
        }
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  invalid code' });
        lines.push({ k: 'log', t: 'totp  attempts=1  ·  no lockout, no backoff' });
        lines.push({ k: 'note', t: { ar: 'الكود غلط، بس مفيش حد للمحاولات: 7 أكواد صالحة في أي لحظة × محاولات بلا حد = مساحة تخمين حقيقية.', en: 'The code is wrong, but there is no attempt cap: seven valid codes at any moment times unlimited attempts is a real guessing space.' } });
        verdict = { ok: false, text: { ar: 'كود غلط: مرفوض، لكن بلا حد للمحاولات.', en: 'A wrong code: refused, but with no attempt cap.' } };
        state = [{ k: 'window', v: '±3 steps' }, { k: 'attempt_cap', v: 'none' }];
        metrics = { window: '±3', reuse: '—', code: '401' };
      }
    } else {
      lines.push({ k: 'log', t: 'totp  window=±1 step (current and previous only)' });
      lines.push({ k: 'log', t: 'store last_used_step = 90519873 for user m.salem' });
      if (valid && step === 'reuse') {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  {"error":"code_already_used"}' });
        lines.push({ k: 'log', t: 'totp  code 847291 → step 90519873 already used → refused' });
        lines.push({ k: 'note', t: { ar: 'الخادم فاكر آخر خطوة مستخدمة، فالكود الواحد بيدخل مرة واحدة بس. النافذة الضيقة قلّلت مساحة التخمين من 7 أكواد لكودين.', en: 'The server remembers the last used step, so a code works once. The narrow window cut the guessing space from seven codes to two.' } });
        verdict = { ok: false, text: { ar: 'إعادة الاستخدام مرفوضة: الكود اتحسب كخطوة مستخدمة.', en: 'Reuse refused: the code is recorded as a used step.' } };
        state = [
          { k: 'window', v: '±1 step (2 codes)' },
          { k: 'last_used_step', v: '90519873' },
          { k: 'reuse', v: 'refused' },
          { k: 'attempt_cap', v: '5 per 15 min' }
        ];
        metrics = { window: '±1', reuse: '✘', code: '401' };
      } else if (valid) {
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /dashboard' });
        lines.push({ k: 'log', t: 'totp  step 90519873 consumed  ·  next code required for any new session' });
        verdict = { ok: false, text: { ar: 'كود صحيح مرة واحدة: الدخول شغّال، والتكرار مقفول.', en: 'A valid code, once: sign-in works and reuse is closed.' } };
        state = [{ k: 'window', v: '±1' }, { k: 'step_consumed', v: '90519873' }];
        metrics = { window: '±1', reuse: '✘', code: '302' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  invalid code (attempt 1 of 5)' });
        verdict = { ok: false, text: { ar: 'كود غلط: مرفوض، ومعاه عدّاد محاولات.', en: 'A wrong code: refused, with an attempt counter.' } };
        state = [{ k: 'attempts', v: '1 / 5' }];
        metrics = { window: '±1', reuse: '✘', code: '401' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 22 — رش كلمات السر: كلمة واحدة على ألف حساب.
// الفكرة: بدل ما تحاول ألف مرة على حساب واحد، تحاول مرة واحدة على ألف حساب.
// قفل الحساب ما بيمنعش الهجوم ده، لأن كل حساب بيشوف محاولة واحدة بس.
// الدفاع: قائمة كلمات محظورة + كشف الأنماط الموزّعة + MFA.
SEC.define({
  num: 22, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'الرش: كلمة سر واحدة على ألف حساب', en: 'Spraying: one password across a thousand accounts' },
  subtitle: { ar: 'محاولة واحدة لكل حساب', en: 'one attempt per account' },
  card: {
    ar: 'بدل 3,847 محاولة على حساب واحد، جرّب «Winter2026!» مرة واحدة على كل حساب. قفل الحساب ما بيلاحظش، لأن كل حساب شاف محاولة واحدة.',
    en: 'Instead of 3,847 attempts on one account, try "Winter2026!" once on every account. Lockout notices nothing, because each account saw a single attempt.'
  },
  fact: {
    ar: 'قفل الحساب بيحمي من التكرار على نفس الحساب، ومش بيحمي من التوزيع. 2,000 محاولة على 2,000 حساب = 2,000 حدث 4625 بس معدل منخفض لكل حساب. الأرقام بتقول إن كلمة سر واحدة مطابقة لسياسة الشركة بتنجح مع نسبة صغيرة من الموظفين — ونسبة صغيرة من 2,000 كفاية.',
    en: 'Account lockout protects against repetition on one account, not against distribution. Two thousand attempts over two thousand accounts is two thousand 4625 events with a low rate each. The numbers say one password that satisfies the company policy will match a small share of staff, and a small share of two thousand is enough.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف عدد الحسابات اللي فتحت وقفل الحساب اللي ما اشتغلش. بعدها فعّل الدفاع: الكلمة نفسها مرفوضة من قائمة الكلمات المحظورة، وMFA بيمنع الدخول حتى لو صحّت.',
    en: 'Run the attack and count the accounts that opened, with lockout never firing. Then switch the defence on: the password itself is refused by the banned list, and MFA blocks the sign-in even when it is correct.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> قفل الحساب لوحده أعمى عن التوزيع. <b>قائمة كلمات محظورة</b> بتمنع الكلمة الشائعة من الأساس، و<b>MFA</b> بتخلّي الكلمة الصح لوحدها مش كفاية، و<b>قاعدة SIEM</b> بترصد النمط: كلمة واحدة على حسابات كثيرة.',
    en: '<b>Takeaway:</b> lockout alone is blind to distribution. A <b>banned-password list</b> stops the common password at the source, <b>MFA</b> makes a correct password insufficient on its own, and a <b>SIEM rule</b> catches the pattern: one password across many accounts.'
  },
  source: { label: 'MITRE ATT&CK T1110.003 — Password Spraying', url: 'https://attack.mitre.org/techniques/T1110/003/' },
  mitre: 'T1110.003',
  target: {
    name: { ar: 'بوابة VPN — دخول الموظفين', en: 'Staff VPN — employee login' },
    url: 'https://vpn.example/login',
    stack: { ar: 'قفل بعد 5 محاولات لكل حساب، بدون كشف أنماط موزّعة', en: 'lockout after five attempts per account, no distributed-pattern detection' },
    holds: { ar: '2,000 حساب موظف على شبكة الشركة الداخلية', en: '2,000 staff accounts on the internal network' }
  },
  control: {
    name: { ar: 'كلمات محظورة + كشف أنماط + MFA', en: 'Banned passwords + pattern detection + MFA' },
    layer: { ar: 'طبقة المصادقة والمراقبة', en: 'authentication and monitoring' },
    how: {
      ar: 'قائمة كلمات محظورة (شائعة + كلمات الشركة + الموسمية) بترفض الكلمة وقت التعيين ووقت الدخول. وMFA على VPN. وقاعدة SIEM: أكثر من 20 حساب مختلف بمحاولة فاشلة في 10 دقائق من نفس الشبكة = إنذار.',
      en: 'A banned-password list (common passwords, company name, seasons) refuses the password at set time and at login. MFA sits on the VPN. A SIEM rule fires when more than twenty distinct accounts fail within ten minutes from the same network.'
    }
  },
  payload: {
    label: { ar: 'الكلمة اللي هترشها', en: 'the password you spray' },
    value: 'Winter2026!',
    presets: [
      { label: { ar: 'موسمية', en: 'seasonal' }, value: 'Winter2026!' },
      { label: { ar: 'اسم الشركة', en: 'company name' }, value: 'Noor@2026' },
      { label: { ar: 'عشوائية', en: 'random' }, value: 'kR8#vQ2!zL5@nM9' }
    ]
  },
  knob: {
    label: { ar: 'عدد الحسابات المستهدفة', en: 'accounts targeted' },
    min: 50, max: 2000, step: 50, value: 2000
  },
  metrics: [
    { key: 'hits', label: { ar: 'حسابات فتحت', en: 'accounts opened' } },
    { key: 'lock', label: { ar: 'حسابات اتقفلت', en: 'lockouts fired' } },
    { key: 'rate', label: { ar: 'نسبة النجاح', en: 'hit rate' } }
  ],
  run: function (p) {
    var pw = (p.payload || '').trim();
    var n = p.knob == null ? 2000 : p.knob;
    var common = /^(winter|summer|spring|autumn|noor@|password)/i.test(pw);
    var hits = common ? Math.max(1, Math.round(n * 0.004)) : 0;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /login  ×' + n + '  (one attempt per account, ~1 req/s, spread over 3 hours)' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'auth  ' + n + ' attempts · 1 per account · lockout threshold 5 → never reached' });
      if (hits) {
        lines.push({ k: 'log', t: 'auth  ' + hits + ' accounts accepted "' + pw + '"  (0.4% of staff chose it)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found ×' + hits + '  →  Set-Cookie: vpn_sid=…' });
        lines.push({ k: 'log', t: 'siem  ' + n + ' × 4625 across ' + n + ' accounts over 3 h  ·  below the per-account rule, no alert' });
        lines.push({ k: 'note', t: { ar: 'كل حساب شاف محاولة واحدة، فقفل الحساب ما اشتغلش. اللي اشتغل هو النمط الكلي — ومحدش كان بيراقبه.', en: 'Each account saw one attempt, so lockout never fired. What did happen is the aggregate pattern, and nobody was watching it.' } });
        verdict = { ok: true, text: { ar: hits + ' حساب فتحوا بكلمة سر واحدة، بدون أي قفل.', en: hits + ' accounts opened with one password, with no lockout at all.' } };
        state = [
          { k: 'accounts_targeted', v: String(n) },
          { k: 'attempts_per_account', v: '1' },
          { k: 'lockouts', v: '0 (threshold 5)' },
          { k: 'accounts_opened', v: String(hits) },
          { k: 'detection', v: 'per-account rule only → silent' }
        ];
        metrics = { hits: String(hits), lock: '0', rate: '0.4%' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 ×' + n });
        lines.push({ k: 'note', t: { ar: 'الكلمة دي مش من الكلمات المتوقعة، فما فيش حساب فتح. الرش بيعتمد على توقّع كلمة الموظف.', en: 'This password is not one staff would pick, so no account opened. Spraying depends on predicting what staff choose.' } });
        verdict = { ok: false, text: { ar: 'مفيش حساب فتح: الكلمة مش متوقعة.', en: 'No account opened: the password is not a predictable one.' } };
        state = [{ k: 'accounts_targeted', v: String(n) }, { k: 'accounts_opened', v: '0' }];
        metrics = { hits: '0', lock: '0', rate: '0%' };
      }
    } else {
      lines.push({ k: 'log', t: 'policy  password "' + pw + '" is on the banned list (common + seasonal + company terms)' });
      lines.push({ k: 'log', t: 'auth    ' + n + ' attempts → 0 accepted · all rejected before hashing' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 ×' + n + '  ·  and 3 accounts that already held it were forced to reset' });
      lines.push({ k: 'log', t: 'siem    rule 1041: >20 distinct accounts failing in 10 min from one ASN → alert + block ASN' });
      lines.push({ k: 'note', t: { ar: 'الكلمة مرفوضة أصلًا، والحسابات القديمة اللي كانت شايلاها اتجبرت تغيّرها. وMFA كانت هتوقف الدخول حتى لو الكلمة صحّت.', en: 'The password is refused outright, accounts that already held it were forced to change, and MFA would have stopped the sign-in even if the password were correct.' } });
      verdict = { ok: false, text: { ar: 'الكلمة محظورة، والحسابات اللي كانت شايلاها اتأمّنت، والـASN اتحجب.', en: 'The password is banned, accounts that held it were secured, and the ASN was blocked.' } };
      state = [
        { k: 'banned_list', v: 'common + seasonal + company terms (≈100k entries)' },
        { k: 'accounts_opened', v: '0' },
        { k: 'forced_resets', v: '3' },
        { k: 'mfa', v: 'required on VPN' },
        { k: 'alert', v: 'rule 1041 fired at 20 accounts / 10 min' }
      ];
      metrics = { hits: '0', lock: '—', rate: '0%' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

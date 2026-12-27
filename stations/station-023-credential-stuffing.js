// المحطة 23 — حشو بيانات الاعتماد: قوائم مسرّبة بتتجرّب على موقعك.
// الفكرة: المهاجم ما بيخمّنش؛ بياخد إيميل/باسورد من تسريبات سابقة ويجرّبها.
// اللي بيعيد استخدام نفس الكلمة في مكانين بيقع. الدفاع: فحص الكلمات المسرّبة + MFA + ربط الجهاز.
SEC.define({
  num: 23, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'حشو بيانات: كلمة السر القديمة بتفتح حسابك الجديد', en: 'Credential stuffing: the old password opens the new account' },
  subtitle: { ar: 'مفيش تخمين، فيه إعادة استخدام', en: 'no guessing, just reuse' },
  card: {
    ar: 'قائمة فيها مليون إيميل وكلمة سر من تسريبات قديمة. نسبة صغيرة منهم بيعيدوا استخدام نفس الكلمة — وده كل اللي محتاجه المهاجم.',
    en: 'A list holds a million email and password pairs from old breaches. A small share of people reused the password, and that is all the attacker needs.'
  },
  fact: {
    ar: 'معدل النجاح في الحشو عادة بين 0.1% و2% حسب القطاع. مليون زوج × 0.5% = 5,000 حساب. الفرق بين الحشو والتخمين إن كل محاولة «صحيحة» إحصائيًا، فقفل الحساب بيتفعّل بسرعة أكبر — عشان كده المهاجم بيوزّع المحاولات على IPs كثيرة وببطء.',
    en: 'Stuffing success rates typically run between 0.1% and 2% depending on the sector. A million pairs at 0.5% is 5,000 accounts. Unlike guessing, each attempt is statistically likely to be right, so lockouts fire sooner, which is why attackers spread attempts across many addresses and slow down.'
  },
  tryThis: {
    ar: 'كبّر القائمة وشوف عدد الحسابات اللي بتفتح. بعدها فعّل الدفاع: الكلمة المسرّبة بترفض وقت التعيين ووقت الدخول، وMFA بتوقف الدخول حتى لو الكلمة صح، وربط الجهاز بيكشف المكان الجديد.',
    en: 'Grow the list and watch how many accounts open. Then switch the defence on: a breached password is refused at set time and at login, MFA stops the sign-in even when the password is right, and device binding flags the new location.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المشكلة مش قوة الكلمة، المشكلة إنها <b>مستخدمة في مكان تاني</b>. افحص الكلمة ضد قوائم التسريبات (بـk‑anonymity بدون ما تبعت الكلمة نفسها)، واطلب <b>MFA</b>، واربط الجلسة بجهاز معروف.',
    en: '<b>Takeaway:</b> the problem is not password strength, it is that the password is <b>used somewhere else</b>. Check it against breach corpora (k-anonymity, without sending the password), require <b>MFA</b>, and bind sessions to a known device.'
  },
  source: { label: 'OWASP Cheat Sheet — Credential Stuffing Prevention', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html' },
  mitre: 'T1110.004',
  target: {
    name: { ar: 'بوابة العملاء — شاشة الدخول', en: 'Customer portal — login' },
    url: 'https://portal.example/login',
    stack: { ar: 'بدون فحص كلمات مسرّبة، بدون MFA، جلسة بالكوكي فقط', en: 'no breached-password check, no MFA, cookie-only session' },
    holds: { ar: 'حسابات العملاء وبيانات الفواتير ووسائل الدفع', en: 'customer accounts, invoices and payment methods' }
  },
  control: {
    name: { ar: 'فحص الكلمات المسرّبة + MFA + ربط الجهاز', en: 'Breached-password check + MFA + device binding' },
    layer: { ar: 'طبقة المصادقة', en: 'the authentication layer' },
    how: {
      ar: 'وقت التعيين ووقت الدخول، الكلمة بتتقارن بقوائم التسريبات بـk‑anonymity (أول 5 حروف من SHA‑1 بس بتتبعت). وMFA على أي دخول من جهاز جديد، وحد للمحاولات لكل شريحة IP.',
      en: 'At set time and at login the password is checked against breach corpora with k-anonymity (only the first five characters of its SHA-1 leave the server). MFA applies to any sign-in from a new device, and attempts are capped per IP range.'
    }
  },
  payload: {
    label: { ar: 'زوج من القائمة المسرّبة', en: 'a pair from the breached list' },
    value: 'sara.h@portal.example : Summer2021!',
    presets: [
      { label: { ar: 'كلمة قديمة', en: 'an old password' }, value: 'sara.h@portal.example : Summer2021!' },
      { label: { ar: 'كلمة من تسريب', en: 'a breached password' }, value: 'm.salem@portal.example : Noor@12345' },
      { label: { ar: 'زوج عشوائي', en: 'a random pair' }, value: 'x@portal.example : kR8#vQ2!zL5' }
    ]
  },
  knob: {
    label: { ar: 'حجم القائمة (ألف زوج)', en: 'list size (thousand pairs)' },
    min: 10, max: 1000, step: 10, value: 100
  },
  metrics: [
    { key: 'taken', label: { ar: 'حسابات اتفتحت', en: 'accounts opened' } },
    { key: 'rate', label: { ar: 'نسبة النجاح', en: 'success rate' } },
    { key: 'blocked', label: { ar: 'محاولات محجوبة', en: 'attempts blocked' } }
  ],
  run: function (p) {
    var pair = (p.payload || '').trim();
    var pairs = (p.knob == null ? 100 : p.knob) * 1000;
    var breached = /summer20|noor@|12345|password/i.test(pair);
    var taken = breached ? Math.max(1, Math.round(pairs * 0.005)) : 0;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /login  ×' + pairs.toLocaleString('en-US') + '  from 412 rotating IPs, 2 attempts/s each' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'auth  stuffing run: ' + pairs.toLocaleString('en-US') + ' pairs, 0.5% match a live account' });
      if (taken) {
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found ×' + taken.toLocaleString('en-US') + '  ·  valid session each' });
        lines.push({ k: 'log', t: 'auth  ' + taken.toLocaleString('en-US') + ' accounts opened  ·  no MFA challenge (not enrolled)' });
        lines.push({ k: 'log', t: 'siem  distributed failures across 412 IPs → below every per-IP rule' });
        lines.push({ k: 'note', t: { ar: 'الكلمة صحّت لأنها نفس الكلمة اللي اتسرّبت من موقع تاني. المستخدم ما عملش حاجة غلط غير إنه أعاد الاستخدام.', en: 'The password was right because it is the same one leaked from another site. The user did nothing wrong except reuse it.' } });
        verdict = { ok: true, text: { ar: taken.toLocaleString('en-US') + ' حساب اتفتح من قائمة مسرّبة، بدون أي MFA.', en: taken.toLocaleString('en-US') + ' accounts opened from a breached list, with no MFA challenge.' } };
        state = [
          { k: 'pairs_tried', v: pairs.toLocaleString('en-US') },
          { k: 'success_rate', v: '0.5%' },
          { k: 'accounts_opened', v: taken.toLocaleString('en-US') },
          { k: 'mfa', v: 'not enrolled' },
          { k: 'detection', v: 'per-IP rules only → silent' }
        ];
        metrics = { taken: taken.toLocaleString('en-US'), rate: '0.5%', blocked: '0' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401  ·  the pair does not match any live account' });
        lines.push({ k: 'note', t: { ar: 'الزوج ده مش مطابق. الحشو بيعتمد على إعادة الاستخدام، مش على التخمين.', en: 'This pair does not match. Stuffing relies on reuse, not guessing.' } });
        verdict = { ok: false, text: { ar: 'مفيش حساب اتفتح بالزوج ده.', en: 'No account opened with this pair.' } };
        state = [{ k: 'pairs_tried', v: pairs.toLocaleString('en-US') }, { k: 'accounts_opened', v: '0' }];
        metrics = { taken: '0', rate: '0%', blocked: '0' };
      }
    } else {
      lines.push({ k: 'log', t: 'policy  password checked against breach corpus via k-anonymity (SHA-1 prefix only)' });
      lines.push({ k: 'log', t: 'auth    matched pairs refused before hashing · new-device sign-ins require MFA' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 ×' + pairs.toLocaleString('en-US') + '  ·  0 sessions issued' });
      lines.push({ k: 'log', t: 'authz   existing sessions with this password revoked, users forced to reset' });
      lines.push({ k: 'note', t: { ar: 'الكلمة المسرّبة مرفوضة أصلًا، والدخول من جهاز جديد محتاج MFA، والجلسات القديمة اتراجعت.', en: 'The breached password is refused outright, a new device needs MFA, and old sessions were revoked.' } });
      verdict = { ok: false, text: { ar: 'مفيش حساب اتفتح: الكلمة مرفوضة والمحاولة محتاجة عاملًا ثانيًا.', en: 'No account opened: the password is refused and the attempt needs a second factor.' } };
      state = [
        { k: 'breach_check', v: 'k-anonymity lookup → password found in corpus' },
        { k: 'accounts_opened', v: '0' },
        { k: 'mfa', v: 'required on new device' },
        { k: 'forced_resets', v: 'users with the same password notified' },
        { k: 'rate_limit', v: 'per-IP and per-ASN' }
      ];
      metrics = { taken: '0', rate: '0%', blocked: pairs.toLocaleString('en-US') };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

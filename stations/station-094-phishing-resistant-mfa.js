// المحطة 94 — مصادقة مقاومة للتصيّد: المفتاح مش الكود.
// الفكرة: أي مصادقة بتعتمد على كود أو ضغطة بتتقنع. المفتاح المرتبط بالنطاق
// (passkey / FIDO2) مش بيتبعت لأي مكان، فمفيش كود يتسرّب.
SEC.define({
  num: 94, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'مصادقة مقاومة للتصيّد: المفتاح مش الكود', en: 'Phishing-resistant MFA: the key, not the code' },
  subtitle: { ar: 'كود يتقري، ومفتاح ما يتبعتش', en: 'A code can be read, a key cannot be sent' },
  card: {
    ar: 'المهاجم بياخد الكود في الوقت الحقيقي ويستخدمه. المفتاح المرتبط بالنطاق بيتحقق من النطاق نفسه، فلو الصفحة مش نطاقك، المفتاح ما بيشتغلش.',
    en: 'An attacker takes the code in real time and uses it. A domain-bound key checks the domain itself, so on a lookalike page the key simply does not work.'
  },
  fact: {
    ar: 'التدرج: <b>كلمة سر فقط</b> (تتسرّب)، <b>كود OTP</b> (يتقرا ويُستخدم فورًا)، <b>إشعار موافقة</b> (يتقنع بالضغط)، و<b>مفتاح مرتبط بالنطاق</b> (ما يتبعتش، وما يشتغلش على نطاق مشابه). الأخير هو المقاوم للتصيّد فعليًا، وبيقلل هجمات الوسيط أيضًا.',
    en: 'The ladder: <b>password only</b> (leaks), <b>an OTP code</b> (read and reused instantly), <b>a push approval</b> (talked into tapping), and <b>a domain-bound key</b> (cannot be sent, does not work on a lookalike domain). The last one is genuinely phishing-resistant and also reduces relay attacks.'
  },
  tryThis: {
    ar: 'جرّب الأنواع الثلاثة على صفحة مشابهة وشوف مين بينجح. بعدها فعّل الدفاع: مفاتيح مرتبطة بالنطاق مع رجوع آمن.',
    en: 'Try the three methods against a lookalike page and see which succeeds. Then switch the defence on: domain-bound keys with a safe fallback.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> أي سر بيتقال أو بيتبعت، ممكن يتسرّب. <b>مفتاح مرتبط بالنطاق</b> هو الحد الأدنى للحسابات الحساسة.',
    en: '<b>Takeaway:</b> any secret that can be spoken or sent can leak. <b>A domain-bound key</b> is the floor for sensitive accounts.'
  },
  source: { label: 'CISA — Implementing Phishing-Resistant MFA', url: 'https://www.cisa.gov/resources-tools/resources/implementing-phishing-resistant-mfa' },
  mitre: 'T1621',
  target: {
    name: { ar: 'تسجيل الدخول — صفحة مشابهة', en: 'Sign-in — a lookalike page' },
    url: 'https://acme-login.example',
    stack: { ar: 'مصادقة متعددة العوامل', en: 'multi-factor authentication' },
    holds: { ar: 'حساب موظف', en: 'an employee account' }
  },
  control: {
    name: { ar: 'مفاتيح مرتبطة بالنطاق', en: 'Domain-bound keys' },
    layer: { ar: 'طبقة الهوية', en: 'the identity layer' },
    how: {
      ar: 'الحسابات الحساسة بتستخدم مفتاحًا مرتبطًا بالنطاق (passkey/FIDO2)، والرجوع الآمن عند الفقد بيتم بموافقة بشرية وحضور، والأكواد تبقى للمسارات الأقل خطورة فقط.',
      en: 'Sensitive accounts use a domain-bound key (passkey/FIDO2), a lost key recovers through human approval and in-person identity, and codes remain only on lower-risk paths.'
    }
  },
  payload: {
    label: { ar: 'طريقة المصادقة', en: 'auth method' },
    value: 'كود OTP',
    presets: [
      { label: { ar: 'كود OTP', en: 'OTP code' }, value: 'كود OTP' },
      { label: { ar: 'إشعار موافقة', en: 'push approval' }, value: 'إشعار موافقة' },
      { label: { ar: 'مفتاح مرتبط بالنطاق', en: 'domain-bound key' }, value: 'مفتاح مرتبط بالنطاق' }
    ]
  },
  metrics: [
    { key: 'relay', label: { ar: 'إعادة تمرير', en: 'relay' } },
    { key: 'login', label: { ar: 'دخول المهاجم', en: 'attacker login' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var otp = /OTP/.test(t), push = /إشعار/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'phishing page  acme-login.example  ·  auth: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (otp) {
        lines.push({ k: 'log', t: 'page asks for the code  ·  attacker relays it to the real site in 8 seconds' });
        lines.push({ k: 'res', t: 'session established on the real site  ·  cookie copied  ·  attacker inside' });
        lines.push({ k: 'note', t: { ar: 'الكود عمره دقيقة، والمهاجم بيستخدمه في ثواني. الكود بيحمي من التخمين، مش من التصيّد.', en: 'The code lives a minute and the attacker uses it in seconds. A code stops guessing, not phishing.' } });
        verdict = { ok: true, text: { ar: 'الكود اتمرّر في الوقت الحقيقي: الدخول نجح.', en: 'The code was relayed in real time: the login succeeded.' } };
        state = [{ k: 'code_valid', v: 'yes' }, { k: 'relay', v: '8 seconds' }, { k: 'session', v: 'stolen' }];
        metrics = { relay: 'instant', login: 'yes', code: 'phished' };
      } else if (push) {
        lines.push({ k: 'log', t: 'attacker triggers a push  ·  calls the user: "approve the sign-in, it is IT testing"' });
        lines.push({ k: 'res', t: 'user approves  ·  the session belongs to the attacker' });
        verdict = { ok: true, text: { ar: 'إشعار الموافقة اتقنع بالكلام.', en: 'The approval prompt was talked into succeeding.' } };
        state = [{ k: 'approved_by', v: 'the real user' }, { k: 'session', v: 'attacker' }];
        metrics = { relay: 'social', login: 'yes', code: 'approved' };
      } else {
        lines.push({ k: 'log', t: 'page asks for the key  ·  the authenticator checks the origin: acme-login.example' });
        lines.push({ k: 'res', t: 'origin does not match the credential  ·  the key refuses to sign  ·  no session' });
        verdict = { ok: false, text: { ar: 'المفتاح رفض التوقيع لنطاق مختلف.', en: 'The key refused to sign for a different domain.' } };
        state = [{ k: 'origin_check', v: 'failed' }, { k: 'signature', v: 'none' }, { k: 'session', v: 'none' }];
        metrics = { relay: 'impossible', login: 'no', code: 'resisted' };
      }
    } else {
      lines.push({ k: 'log', t: 'enrolment  passkeys for all admin and finance accounts  ·  2 keys per person' });
      lines.push({ k: 'log', t: 'policy  the key signs only for the real origin  ·  no code fallback on sensitive roles' });
      lines.push({ k: 'log', t: 'recovery  lost key → in-person identity check + manager approval, logged' });
      lines.push({ k: 'res   the lookalike page received no signature  ·  campaign affected 0 accounts' });
      lines.push({ k: 'siem   sign-in from a new device with a password but no key → alert, blocked on sensitive roles' });
      verdict = { ok: false, text: { ar: 'المفاتيح منعت الحملة بالكامل، ومفيش مسار كود للرجوع.', en: 'Keys defeated the whole campaign, and there is no code fallback.' } };
      state = [
        { k: 'method', v: 'passkeys, 2 per person' },
        { k: 'fallback', v: 'none on sensitive roles' },
        { k: 'recovery', v: 'in-person + approval' },
        { k: 'accounts_affected', v: '0' }
      ];
      metrics = { relay: 'impossible', login: 'no', code: 'enforced' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

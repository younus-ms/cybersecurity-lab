// المحطة 21 — القوة الغاشمة على شاشة الدخول.
// الفكرة: شاشة دخول بدون حد للمحاولات = مساحة بحث مفتوحة. كلمة سر ضعيفة بتقع في دقائق.
// الدفاع: حد للمحاولات + قفل الحساب + MFA، وكل محاولة فاشلة بتتسجّل.
SEC.define({
  num: 21, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'القوة الغاشمة: الباسورد بيقع في 3,847 محاولة', en: 'Brute force: the password falls at attempt 3,847' },
  subtitle: { ar: 'شاشة دخول بلا حد', en: 'a login with no limit' },
  card: {
    ar: 'شاشة الدخول بتقبل محاولات بلا حد. بقائمة كلمات سر شائعة، حساب موظف بكلمة سر موسمية بيتفتح في دقائق — والسجل مليان محاولات فاشلة محدش بص لها.',
    en: 'The login accepts unlimited attempts. With a list of common passwords, a staff account with a seasonal password opens in minutes, and the log is full of failed attempts nobody watched.'
  },
  fact: {
    ar: 'المحاولة بتكلّم الخادم في أقل من 100 مللي ثانية، فـ100 محاولة في الثانية ممكنة من اتصال واحد. قائمة زي rockyou فيها 14 مليون كلمة، وكلمات المواسم (<code>Summer2026!</code>) بتتقري بسرعة. من غير قفل ولا حد، الضعف الوحيد هو قوة الكلمة نفسها.',
    en: 'One attempt costs the server under 100 ms, so 100 attempts a second is possible from a single connection. A list like rockyou holds 14 million entries, and seasonal passwords (<code>Summer2026!</code>) are guessed early. With no lockout and no rate limit, the only strength left is the password itself.'
  },
  tryThis: {
    ar: 'زوّد المحاولات في الدقيقة وشوف الكلمة بتظهر في أي محاولة. بعدها فعّل الدفاع: بعد 5 محاولات الحساب بيتقفل، ومعدل الطلبات بيتحدّ، والمحاولات كلها بقت أحداثًا في السجل.',
    en: 'Raise attempts per minute and watch which attempt finds the password. Then switch the defence on: after five failures the account locks, the request rate is capped, and every attempt is a logged event.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> حد للمحاولات + قفل مؤقت + <b>MFA</b> بيمنعوا الهجوم ده قبل ما يعتمد على قوة الكلمة. و<b>مراقبة 4625</b> بتحوّل المحاولات من ضوضاء لإنذار.',
    en: '<b>Takeaway:</b> a rate limit, a temporary lockout and <b>MFA</b> stop this before password strength matters. Watching <b>event 4625</b> turns the noise into an alert.'
  },
  source: { label: 'NIST SP 800-63B-4 — Digital Identity Guidelines (rate limiting, throttling)', url: 'https://pages.nist.gov/800-63-4/sp800-63b.html' },
  mitre: 'T1110.001',
  target: {
    name: { ar: 'بوابة العملاء — شاشة الدخول', en: 'Customer portal — login' },
    url: 'https://portal.example/login',
    stack: { ar: 'شاشة دخول بدون حد للمحاولات، بدون قفل، بدون MFA', en: 'login with no rate limit, no lockout, no MFA' },
    holds: { ar: 'حسابات العملاء والموظفين وبيانات الفواتير', en: 'customer and staff accounts with billing data' }
  },
  control: {
    name: { ar: 'حد للمحاولات + قفل مؤقت + MFA', en: 'Rate limit + temporary lockout + MFA' },
    layer: { ar: 'طبقة المصادقة', en: 'the authentication layer' },
    how: {
      ar: '5 محاولات فاشلة للحساب = قفل 15 دقيقة (423)، وحد 10 محاولات في الدقيقة لكل IP (429)، و<b>MFA</b> بعد كلمة السر الصح. NIST 800-63B بيطلب تحديد معدل المحاولات ومراقبتها.',
      en: 'Five failed attempts lock the account for 15 minutes (423), a cap of ten attempts per minute per IP returns 429, and <b>MFA</b> follows a correct password. NIST 800-63B requires rate limiting and monitoring of attempts.'
    }
  },
  payload: {
    label: { ar: 'كلمة السر المُجرّبة', en: 'the password being tried' },
    value: 'Summer2026!',
    presets: [
      { label: { ar: 'موسمية', en: 'seasonal' }, value: 'Summer2026!' },
      { label: { ar: 'شائعة', en: 'common' }, value: 'P@ssw0rd' },
      { label: { ar: 'قوية', en: 'strong' }, value: 'vN7#qL2$wR9!tY4m' }
    ]
  },
  knob: {
    label: { ar: 'محاولات في الدقيقة', en: 'attempts per minute' },
    min: 1, max: 600, step: 1, value: 120
  },
  metrics: [
    { key: 'tries', label: { ar: 'محاولات قبل النجاح', en: 'attempts to success' } },
    { key: 'rate', label: { ar: 'معدل مسموح', en: 'allowed rate' } },
    { key: 'state', label: { ar: 'حالة الحساب', en: 'account state' } }
  ],
  run: function (p) {
    var pw = (p.payload || '').trim();
    var rate = p.knob == null ? 120 : p.knob;
    var weak = /^(summer|winter|spring|autumn|password|p@ssw0rd|123456)/i.test(pw);
    var foundAt = weak ? 3847 : 0;
    var minutes = foundAt ? Math.ceil(foundAt / rate) : 0;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /login  {"user":"m.salem@portal.example","pass":"' + pw + '"}' });

    if (!p.defended) {
      if (foundAt) {
        lines.push({ k: 'log', t: 'auth  attempt 1…3847  all 401  ·  no lockout, no delay, no cap' });
        lines.push({ k: 'log', t: 'auth  attempt 3847 → 302 /dashboard  (password accepted)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /dashboard   Set-Cookie: sid=…' });
        lines.push({ k: 'log', t: 'audit  3,846 × 4625 (failed logon)  ·  1 × 4624 (success)  — nobody alerted' });
        lines.push({ k: 'note', t: { ar: 'الحساب اتفتح في ' + minutes + ' دقيقة بمعدل ' + rate + ' محاولة/دقيقة. اللي في السجل كافي للكشف، بس محدش بيقرأه.', en: 'The account opened in ' + minutes + ' minute(s) at ' + rate + ' attempts per minute. The log holds enough to detect it; nobody reads it.' } });
        verdict = { ok: true, text: { ar: 'كلمة السر اتكسرت بعد 3,847 محاولة، والحساب مفتوح.', en: 'The password broke after 3,847 attempts and the account is open.' } };
        state = [
          { k: 'attempts', v: '3,847' },
          { k: 'elapsed', v: minutes + ' min at ' + rate + '/min' },
          { k: 'lockout', v: 'none' },
          { k: 'mfa', v: 'not enrolled' },
          { k: 'audit', v: '3,846 failed + 1 success (no alert rule)' }
        ];
        metrics = { tries: '3,847', rate: String(rate), state: 'open' };
      } else {
        lines.push({ k: 'log', t: 'auth  attempts exhausted the list (14,344,391 entries in rockyou)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  (last attempt)' });
        lines.push({ k: 'note', t: { ar: 'الكلمة دي مش في القائمة، فالهجوم فشل. القوة الغاشمة بتنجح مع الكلمات الضعيفة، والكلمة الطويلة العشوائية بتوقفها.', en: 'This password is not in the list, so the attack failed. Brute force wins against weak passwords; a long random one stops it.' } });
        verdict = { ok: false, text: { ar: 'القائمة خلصت بدون نتيجة: الكلمة قوية.', en: 'The list ran out with no hit: the password is strong.' } };
        state = [{ k: 'attempts', v: '14,344,391 (list exhausted)' }, { k: 'lockout', v: 'none' }];
        metrics = { tries: '—', rate: String(rate), state: 'closed' };
      }
    } else {
      lines.push({ k: 'log', t: 'auth  attempt 1..5 → 401  ·  attempt 6 → 423 Locked (15 min)' });
      lines.push({ k: 'log', t: 'ratelimit  ip=203.0.113.44  → 429 after 10 req/min' });
      lines.push({ k: 'res', t: 'HTTP/1.1 423 Locked  ·  {"error":"account_temporarily_locked","retry_after":900}' });
      lines.push({ k: 'log', t: 'siem  rule 1002: 5×4625 in 60 s on one account → alert (severity high)' });
      lines.push({ k: 'note', t: { ar: 'الهجوم وقف عند المحاولة الخامسة، ومعدل الطلبات اتحدّ، والإنذار اتصاعد. الكلمة نفسها ما بقتش الخط الدفاع الوحيد.', en: 'The attack stopped at the fifth attempt, the request rate was capped and an alert fired. The password is no longer the only line of defence.' } });
      verdict = { ok: false, text: { ar: 'الحساب اتقفل بعد 5 محاولات والـIP اتحدّ: مفيش محاولة 3,847.', en: 'The account locked after five attempts and the IP was capped: there is no attempt 3,847.' } };
      state = [
        { k: 'lockout', v: 'after 5 failures → 15 min (423)' },
        { k: 'rate_limit', v: '10 req/min per IP (429)' },
        { k: 'mfa', v: 'required after a correct password' },
        { k: 'alert', v: 'SIEM rule 1002 fired at attempt 5' },
        { k: 'account', v: 'locked (unlock via support)' }
      ];
      metrics = { tries: '5', rate: '10', state: 'locked' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

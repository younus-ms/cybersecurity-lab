// المحطة 25 — إرهاق MFA: إشعارات موافقة لحد ما المستخدم يضغط «اسمح».
// الفكرة: لو كلمة السر اتكسرت، المهاجم يبعت إشعارات موافقة متكررة على الموبايل،
// وفي وقت متأخر من الليل المستخدم بيوافق من غير ما يقرأ. الدفاع: مطابقة رقم + حد للإشعارات.
SEC.define({
  num: 25, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'إرهاق MFA: 14 إشعار لحد ما الضحية يوافق', en: 'MFA fatigue: fourteen pushes until the victim taps approve' },
  subtitle: { ar: 'العامل البشري في الثانية', en: 'the human factor as the second factor' },
  card: {
    ar: 'بعد كسر كلمة السر، المهاجم يبعت إشعارات موافقة كل دقيقة. في الليل، الضحية بيوافق عشان ينام — والمصادقة الثنائية بقت صفر.',
    en: 'After cracking the password, the attacker sends an approval prompt every minute. At night the victim approves just to sleep, and the second factor becomes zero.'
  },
  fact: {
    ar: 'MFA بتقلّل المخاطر، مش بتلغيها. الإشعار البسيط «موافق/رفض» من غير سياق بيحوّل القرار للمستخدم في أسوأ لحظة. الحل المعروف: <b>مطابقة الأرقام</b> (المستخدم لازم يختار الرقم الظاهر على الشاشة)، وحد لعدد الإشعارات، وتنبيه على الرفض المتكرر.',
    en: 'MFA reduces risk; it does not remove it. A bare approve/deny prompt with no context hands the decision to the user at the worst moment. The known fixes: <b>number matching</b> (the user must choose the number shown on the screen), a cap on prompts, and an alert on repeated denials.'
  },
  tryThis: {
    ar: 'زوّد عدد الإشعارات وشوف في أي إشعار الموافقة حصلت. بعدها فعّل الدفاع: مطابقة رقم، وحد 3 إشعارات في الساعة، ورفض متكرر بيعمل تنبيه.',
    en: 'Raise the number of prompts and see which one gets approved. Then switch the defence on: number matching, a cap of three prompts per hour, and repeated denials raise an alert.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> MFA محتاجة تصميم. <b>مطابقة رقم</b> بتمنع الموافقة العشوائية، و<b>حد للإشعارات</b> بيقتل التكرار، و<b>تنبيه على الرفض المتكرر</b> بيقول للفريق إن كلمة السر اتكسرت.',
    en: '<b>Takeaway:</b> MFA needs design. <b>Number matching</b> stops a blind approval, a <b>prompt cap</b> kills repetition, and an <b>alert on repeated denials</b> tells the team the password is already broken.'
  },
  source: { label: 'CISA — Implementing Phishing-Resistant MFA', url: 'https://www.cisa.gov/sites/default/files/2023-10/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf' },
  mitre: 'T1621',
  target: {
    name: { ar: 'بوابة VPN — مصادقة ثنائية بالإشعار', en: 'Staff VPN — push MFA' },
    url: 'https://vpn.example/mfa',
    stack: { ar: 'إشعار موافق/رفض بدون رقم، بدون حد، بدون تنبيه', en: 'approve/deny push with no number, no cap, no alerting' },
    holds: { ar: 'الدخول للشبكة الداخلية بعد كلمة سر صحيحة', en: 'access to the internal network after a correct password' }
  },
  control: {
    name: { ar: 'مطابقة رقم + حد للإشعارات + تنبيه', en: 'Number matching + prompt cap + alerting' },
    layer: { ar: 'إعداد المصادقة', en: 'the authenticator configuration' },
    how: {
      ar: 'الإشعار بيطلب من المستخدم يدخل الرقم الظاهر على شاشة الدخول (مطابقة رقم)، وبحد أقصى 3 إشعارات في الساعة لكل حساب. أي رفض مرتين ورا بعض بيعمل تنبيه للفريق الأمني.',
      en: 'The prompt asks the user to type the number shown on the sign-in screen (number matching), with at most three prompts per hour per account. Two denials in a row raise an alert to the security team.'
    }
  },
  knob: {
    label: { ar: 'عدد الإشعارات المرسلة', en: 'prompts sent' },
    min: 1, max: 50, step: 1, value: 14
  },
  metrics: [
    { key: 'sent', label: { ar: 'إشعارات', en: 'prompts' } },
    { key: 'at', label: { ar: 'الموافقة عند', en: 'approved at' } },
    { key: 'state', label: { ar: 'النتيجة', en: 'outcome' } }
  ],
  run: function (p) {
    var n = p.knob == null ? 14 : p.knob;
    var approveAt = Math.min(n, 14);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /login  password=correct  →  MFA challenge issued' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'mfa  push #1 … #' + n + '  (one every 60 s, 02:00 local)' });
      if (n >= 14) {
        lines.push({ k: 'log', t: 'mfa  push #14 approved by m.salem at 02:14:07 (after 13 denials)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  /dashboard   vpn_sid issued' });
        lines.push({ k: 'log', t: 'siem  13 denials in 14 min on one account — no rule configured' });
        lines.push({ k: 'note', t: { ar: 'المستخدم ما عملش حاجة غلط: ضغط «اسمح» في نص الليل عشان الإشعارات تقف. المصادقة الثانية اتحوّلت لقرار تحت ضغط.', en: 'The user did nothing wrong: they tapped approve at 2 a.m. to make the prompts stop. The second factor became a decision under pressure.' } });
        verdict = { ok: true, text: { ar: 'الموافقة حصلت عند الإشعار الـ14: الجلسة اتفتحت بصلاحية VPN كاملة.', en: 'Approval came at prompt 14: a full VPN session opened.' } };
        state = [
          { k: 'prompts_sent', v: String(n) },
          { k: 'denials', v: String(n - 1) },
          { k: 'approved_at', v: '02:14:07 (prompt #14)' },
          { k: 'prompt_type', v: 'approve/deny, no number' },
          { k: 'alert', v: 'none' }
        ];
        metrics = { sent: String(n), at: '#14', state: 'approved' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  MFA not completed (' + n + ' denials)' });
        lines.push({ k: 'note', t: { ar: 'المستخدم رفض كل الإشعارات. جرّب عددًا أكبر — الهجوم بيعتمد على التكرار.', en: 'The user denied every prompt. Try more: the attack depends on repetition.' } });
        verdict = { ok: false, text: { ar: 'كل الإشعارات اترفضت: مفيش دخول.', en: 'Every prompt was denied: no access.' } };
        state = [{ k: 'prompts_sent', v: String(n) }, { k: 'denials', v: String(n) }, { k: 'approved_at', v: '—' }];
        metrics = { sent: String(n), at: '—', state: 'denied' };
      }
    } else {
      lines.push({ k: 'log', t: 'mfa  push #1 → requires number matching (screen shows 47)' });
      lines.push({ k: 'log', t: 'mfa  push #2 → requires number matching' });
      lines.push({ k: 'log', t: 'mfa  push #3 → requires number matching' });
      lines.push({ k: 'log', t: 'mfa  cap reached (3/hour) → further challenges refused' });
      lines.push({ k: 'res', t: 'HTTP/1.1 429 Too Many Requests  ·  {"error":"mfa_prompt_limit"}' });
      lines.push({ k: 'log', t: 'siem  rule 2210: 3 denials in 3 min → alert to SOC, session blocked, password reset forced' });
      lines.push({ k: 'note', t: { ar: 'المستخدم مش مطالب يقرر «اسمح ولا لأ»: لازم يقرأ رقمًا من الشاشة. والحد وقف التكرار، والتنبيه وصل للفريق.', en: 'The user is not asked to decide approve or deny: they must read a number off the screen. The cap stopped the repetition, and the alert reached the team.' } });
      verdict = { ok: false, text: { ar: 'الموافقة العشوائية بقت مستحيلة، والحد قفل المحاولة عند 3 إشعارات.', en: 'A blind approval is now impossible, and the cap closed the attempt at three prompts.' } };
      state = [
        { k: 'prompt_type', v: 'number matching (TOTP-like code shown)' },
        { k: 'cap', v: '3 prompts/hour → 429' },
        { k: 'approved_at', v: '—' },
        { k: 'alert', v: 'rule 2210 fired after 3 denials' },
        { k: 'follow_up', v: 'password reset forced, session denied' }
      ];
      metrics = { sent: '3', at: '—', state: 'blocked' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

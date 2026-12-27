// المحطة 51 — كتابة قاعدة SIEM: من الحدث الخام للتنبيه.
// الفكرة: نفس الهجمات اللي فاتت بقت أحداثًا في السجل؛ المحطة دي بتوريك إزاي القاعدة بتتحول
// من "كل محاولة فاشلة" (ضوضاء) إلى "فشل متكرر من مصدر واحد ثم نجاح" (تنبيه مفيد).
SEC.define({
  num: 51, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'قاعدة SIEM: من الحدث الخام للتنبيه', en: 'A SIEM rule: from raw event to alert' },
  subtitle: { ar: 'عتبة، ارتباط، ثم تنبيه واحد مفيد', en: 'Threshold, correlation, then one useful alert' },
  card: {
    ar: 'القاعدة الضعيفة بتنبّه على كل محاولة فاشلة فبتغرق المحلل. القاعدة الجيدة بتربط الفشل المتكرر بمصدر واحد وبعدين بنجاح — وتنبّه مرة واحدة.',
    en: 'A weak rule alerts on every failed attempt and drowns the analyst. A good rule correlates repeated failure from one source with a following success, and alerts once.'
  },
  fact: {
    ar: 'في SIEM الحدث بيتحوّل لسجل منظّم (اسم المستخدم، المصدر، النتيجة، الوقت)، والقاعدة بتوصف <b>تسلسلًا</b>: عشرة إخفاقات من نفس المصدر خلال دقيقتين، بعدها نجاح. <b>العتبة</b> بتقلل الضوضاء، و<b>الارتباط</b> بيرفع الدقة، و<b>النافذة الزمنية</b> بتمنع التنبيه على أحداث مش مرتبطة.',
    en: 'In a SIEM an event becomes a structured record (user, source, result, time), and a rule describes a <b>sequence</b>: ten failures from one source within two minutes, then a success. <b>Thresholds</b> cut noise, <b>correlation</b> raises precision, and <b>time windows</b> stop alerts on unrelated events.'
  },
  tryThis: {
    ar: 'جرّب العتبات الثلاثة وشوف عدد التنبيهات وجودتها. بعدها فعّل الدفاع: القاعدة مرتبطة بالخريطة، فالتنبيه بيروح لمالك الجهاز مع سياقه.',
    en: 'Try the three thresholds and watch the alert count and quality. Then switch the defence on: the rule is mapped and routed, so the alert reaches the device owner with context.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> القاعدة بتتقاس بالدقة مش بالعدد. <b>عتبة + ارتباط + نافذة زمنية + مالك واضح</b> هي الفرق بين تنبيه بيتصرف عليه وضوضاء بتتجاهل.',
    en: '<b>Takeaway:</b> a rule is measured by precision, not volume. <b>Threshold + correlation + time window + a named owner</b> is the difference between an alert that gets acted on and noise that gets ignored.'
  },
  source: { label: 'MITRE ATT&CK T1110 — Brute Force', url: 'https://attack.mitre.org/techniques/T1110/' },
  mitre: 'T1110',
  target: {
    name: { ar: 'منصة SIEM — سجلات الدخول', en: 'A SIEM — authentication logs' },
    url: 'siem://events/auth',
    stack: { ar: 'سجلات موحّدة من الدومين وVPN', en: 'unified logs from the domain and the VPN' },
    holds: { ar: 'السجل الكامل لكل محاولة دخول', en: 'the full record of every sign-in attempt' }
  },
  control: {
    name: { ar: 'قاعدة مرتبطة بمالك ومسجّلة في الخريطة', en: 'A correlated rule with an owner, mapped in the registry' },
    layer: { ar: 'طبقة الكشف', en: 'the detection layer' },
    how: {
      ar: 'القاعدة بتتسجّل بمعرّف، وبتتربط بتقنية ATT&CK، وبيتحدد لها مالك (فريق الجهاز) ومسار تصعيد، وبتتجرّب على أحداث تاريخية قبل التفعيل عشان تُقاس دقتها.',
      en: 'The rule gets an ID, a mapping to an ATT&CK technique, a named owner (the endpoint team) and an escalation path, and it is back-tested on historical events before it goes live so its precision can be measured.'
    }
  },
  payload: {
    label: { ar: 'عتبة القاعدة', en: 'rule threshold' },
    value: '5 إخفاقات / 2 دقيقة',
    presets: [
      { label: { ar: '1 إخفاق', en: '1 failure' }, value: '1 إخفاق / بلا نافذة' },
      { label: { ar: '5 إخفاقات / 2 دقيقة', en: '5 failures / 2 min' }, value: '5 إخفاقات / 2 دقيقة' },
      { label: { ar: '10 إخفاقات / 2 دقيقة + نجاح', en: '10 failures / 2 min + success' }, value: '10 إخفاقات / 2 دقيقة + نجاح' }
    ]
  },
  metrics: [
    { key: 'alerts', label: { ar: 'تنبيهات', en: 'alerts' } },
    { key: 'precision', label: { ar: 'الدقة', en: 'precision' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var one = /^1 /.test(t), corr = /نجاح|success/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'rule  "auth-failure-burst"  ·  window ' + (one ? 'none' : '120s') + '  ·  group by src_ip, user' });

    if (!p.defended) {
      if (one) {
        lines.push({ k: 'log', t: 'match  every failed sign-in (no threshold, no correlation)' });
        lines.push({ k: 'res', t: 'alerts/day 4182  ·  true positives 6  ·  precision 0.14%' });
        lines.push({ k: 'note', t: { ar: 'المحلل بيسدّد على آلاف التنبيهات، فبيتعلّم تجاهلها. دي أخطر نتيجة: الإنهاك.', en: 'The analyst wades through thousands of alerts and learns to ignore them. That is the real damage: fatigue.' } });
        verdict = { ok: true, text: { ar: 'تنبيه لكل محاولة: ضوضاء مش كشف.', en: 'An alert per attempt: noise, not detection.' } };
        state = [{ k: 'rule', v: 'auth-failure-burst' }, { k: 'threshold', v: 'none' }, { k: 'precision', v: '0.14%' }];
        metrics = { alerts: '4182', precision: '0.14%', code: 'noisy' };
      } else if (corr) {
        lines.push({ k: 'log', t: 'match  10 failures from one src_ip, then a success for the same user within 120s' });
        lines.push({ k: 'res', t: 'alerts/day 4  ·  true positives 4  ·  precision 100%' });
        lines.push({ k: 'log', t: 'field  src_ip, user, mfa_result, device_id  ·  all present' });
        lines.push({ k: 'note', t: { ar: 'القاعدة بقت دقيقة، بس محتاجة مالك: مين اللي بيتصرف على التنبيه في 3 الفجر؟', en: 'The rule is now precise, but it needs an owner: who acts on the alert at 3 AM?' } });
        verdict = { ok: false, text: { ar: 'قاعدة دقيقة: أربع تنبيهات كلها حقيقية.', en: 'A precise rule: four alerts, all real.' } };
        state = [{ k: 'rule', v: 'auth-failure-burst' }, { k: 'threshold', v: '10 / 120s + success' }, { k: 'precision', v: '100%' }];
        metrics = { alerts: '4', precision: '100%', code: 'precise' };
      } else {
        lines.push({ k: 'log', t: 'match  5 failures from one src_ip within 120s' });
        lines.push({ k: 'res', t: 'alerts/day 96  ·  true positives 9  ·  precision 9.4%' });
        lines.push({ k: 'note', t: { ar: 'متوسط: العتبة شالت أغلب الضوضاء، بس التنبيه لسه مش بيربط الفشل بنجاح بعده.', en: 'Middle ground: the threshold removed most noise, but the rule still does not tie failure to a following success.' } });
        verdict = { ok: false, text: { ar: 'تنبيه أقل بكتير، والدقة اتحسنت لكن مش كاملة.', en: 'Far fewer alerts, and better precision, but not complete.' } };
        state = [{ k: 'rule', v: 'auth-failure-burst' }, { k: 'threshold', v: '5 / 120s' }, { k: 'precision', v: '9.4%' }];
        metrics = { alerts: '96', precision: '9.4%', code: 'fair' };
      }
    } else {
      lines.push({ k: 'log', t: 'rule  auth-failure-burst v3  ·  id DET-0114  ·  ATT&CK T1110  ·  owner: endpoint team  ·  escalate: P2 → on-call' });
      lines.push({ k: 'log', t: 'backtest  90 days of history  ·  37 matches  ·  34 confirmed incidents  ·  precision 91.9%' });
      lines.push({ k: 'res', t: 'alert enriched with src_ip reputation, device posture and the affected account owner' });
      lines.push({ k: 'siem  rule 0114 fired → routed to endpoint team queue  ·  suppression for the same src_ip: 30 min' });
      verdict = { ok: false, text: { ar: 'القاعدة مسجّلة، ومختبرة، وليها مالك، وبتوصل بسياق.', en: 'The rule is registered, back-tested, owned, and arrives with context.' } };
      state = [
        { k: 'rule_id', v: 'DET-0114 (v3)' },
        { k: 'attck', v: 'T1110' },
        { k: 'owner', v: 'endpoint team, P2' },
        { k: 'precision', v: '91.9% on 90-day backtest' }
      ];
      metrics = { alerts: '4', precision: '91.9%', code: 'owned' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 98 — الإبلاغ عن الحوادث: الموظف أول مستشعر.
// الفكرة: الإبلاغ المتأخر بيكلّف أكتر من أي أداة. المحطة بتقارن ثلاثة أشكال
// إبلاغ وتأثيرها على زمن الاحتواء.
SEC.define({
  num: 98, cat: 'human', icon: SEC.ICON.human,
  title: { ar: 'الإبلاغ: الموظف أول مستشعر عندك', en: 'Reporting: the employee is your first sensor' },
  subtitle: { ar: 'زر واحد، بلا لوم، وبمتابعة', en: 'One button, no blame, and a reply' },
  card: {
    ar: 'موظف شاف رسالة غريبة. لو الإبلاغ صعب أو مخيف، هيسكت. ولو سهل ومفيش فيه لوم، بيبلّغ في دقايق — وساعتها الحادث بيتوقف صغيرًا.',
    en: 'An employee sees an odd message. If reporting is hard or frightening they stay silent. If it is easy and blame-free they report in minutes, and the incident stops small.'
  },
  fact: {
    ar: 'ثلاث عوائق: <b>صعوبة الإبلاغ</b> (بريد أو نموذج طويل)، <b>الخوف من اللوم</b> (لو النقر بيترتب عليه مشكلة)، و<b>عدم وجود رد</b> (بلّغ ومحدش رد عليه، فمش هيبلّغ تاني). الحل: زر واحد، رد تلقائي وتحديث بالنتيجة، وسياسة صريحة إن الإبلاغ مش هيعرّضك لمساءلة.',
    en: 'Three barriers: <b>a hard channel</b> (an email or a long form), <b>fear of blame</b> (if a click leads to trouble), and <b>no reply</b> (report once, hear nothing, never report again). The fix: one button, an automatic reply and an outcome update, and an explicit policy that reporting will not be held against you.'
  },
  tryThis: {
    ar: 'جرّب قنوات الإبلاغ الثلاثة وقارن زمن الاحتواء. بعدها فعّل الدفاع: إبلاغ بضغطة مع رد ومتابعة.',
    en: 'Try the three reporting channels and compare containment time. Then switch the defence on: one-click reporting with a reply and follow-up.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الإبلاغ السريع بيوفّر أسابيع. <b>زر واحد + بلا لوم + رد بالنتيجة</b> هو ما يجعل الموظف مستشعرًا.',
    en: '<b>Takeaway:</b> fast reporting saves weeks. <b>One button + no blame + a reply with the outcome</b> is what turns an employee into a sensor.'
  },
  source: { label: 'NIST SP 800-61 Rev. 2 — Incident handling and reporting', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1566',
  target: {
    name: { ar: 'قناة الإبلاغ الداخلية', en: 'The internal reporting channel' },
    url: 'itsm://report',
    stack: { ar: 'بريد إلى فريق الأمن', en: 'an email to the security team' },
    holds: { ar: 'زمن اكتشاف الحادث', en: 'how fast an incident is discovered' }
  },
  control: {
    name: { ar: 'إبلاغ بضغطة ورد بالنتيجة', en: 'One-click reporting with an outcome reply' },
    layer: { ar: 'طبقة البشر', en: 'the human layer' },
    how: {
      ar: 'زر إبلاغ في البريد والمتصفح، تذكرة آلية فورية، رد تلقائي شاكر، وتحديث للمُبلّغ بالنتيجة، وسياسة مكتوبة بعدم المساءلة، ومقياس لزمن الإبلاغ ومعدل الرد.',
      en: 'A report button in mail and the browser, an instant automatic ticket, a thank-you reply, an outcome update to the reporter, a written no-blame policy, and metrics for report time and reply rate.'
    }
  },
  payload: {
    label: { ar: 'قناة الإبلاغ', en: 'reporting channel' },
    value: 'بريد لفريق الأمن',
    presets: [
      { label: { ar: 'بريد لفريق الأمن', en: 'email to security' }, value: 'بريد لفريق الأمن' },
      { label: { ar: 'نموذج طويل', en: 'long form' }, value: 'نموذج طويل' },
      { label: { ar: 'زر إبلاغ', en: 'report button' }, value: 'زر إبلاغ' }
    ]
  },
  metrics: [
    { key: 'time', label: { ar: 'زمن الإبلاغ', en: 'report time' } },
    { key: 'contain', label: { ar: 'زمن الاحتواء', en: 'containment' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var mail = /بريد/.test(t), form = /نموذج/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'employee spots a suspicious message  ·  channel: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (mail) {
        lines.push({ k: 'log', t: 'employee writes an email to security@  ·  no ticket, no owner, lands in a shared inbox' });
        lines.push({ k: 'res', t: 'seen 2 days later  ·  no reply to the reporter  ·  4 more staff clicked in between' });
        lines.push({ k: 'note', t: { ar: 'الإبلاغ وصل، ومحدش رد. المرة الجاية الموظف مش هيبلّغ.', en: 'The report arrived and nobody replied. Next time the employee will not bother.' } });
        verdict = { ok: true, text: { ar: 'الإبلاغ ضاع في صندوق مشترك، والاحتواء اتأخر يومين.', en: 'The report was lost in a shared inbox and containment came two days late.' } };
        state = [{ k: 'report_time', v: 'immediate' }, { k: 'acknowledged', v: 'never' }, { k: 'containment', v: '2 days' }, { k: 'others_affected', v: '4' }];
        metrics = { time: '0 min', contain: '2 days', code: 'lost' };
      } else if (form) {
        lines.push({ k: 'log', t: 'form asks for 14 fields including the full headers and the sender IP' });
        lines.push({ k: 'res', t: 'employee abandons it  ·  tells a colleague instead  ·  nobody reports' });
        verdict = { ok: true, text: { ar: 'نموذج طويل: الإبلاغ ما حصلش أصلًا.', en: 'A long form: the report never happened.' } };
        state = [{ k: 'report_time', v: 'never' }, { k: 'abandoned', v: 'yes' }, { k: 'containment', v: '3 days' }];
        metrics = { time: 'never', contain: '3 days', code: 'no report' };
      } else {
        lines.push({ k: 'log', t: 'one click  ·  ticket opened in 4 seconds with the message attached' });
        lines.push({ k: 'res', t: 'analyst replies in 9 minutes  ·  message purged from 200 inboxes  ·  contained' });
        verdict = { ok: false, text: { ar: 'الإبلاغ وصل في ثوانٍ والاحتواء في دقايق.', en: 'The report arrived in seconds and containment in minutes.' } };
        state = [{ k: 'report_time', v: '4 seconds' }, { k: 'acknowledged', v: '9 minutes' }, { k: 'containment', v: '31 minutes' }];
        metrics = { time: '4 s', contain: '31 min', code: 'fast' };
      }
    } else {
      lines.push({ k: 'log', t: 'button  in the mail client and the browser  ·  ticket auto-created with headers' });
      lines.push({ k: 'log', t: 'policy  no-blame, published  ·  the reporter gets an automatic thank-you and an outcome update' });
      lines.push({ k: 'log', t: 'analyst  triage in 6 minutes  ·  200 messages purged  ·  reporter told the outcome the same day' });
      lines.push({ k: 'res   median report time 4 minutes  ·  containment 22 minutes  ·  report rate 46%' });
      lines.push({ k: 'siem   reports are a data source: 3 reports on one sender auto-open an incident' });
      verdict = { ok: false, text: { ar: 'الموظف بقى مستشعرًا: 4 دقايق للإبلاغ و22 للاحتواء.', en: 'The employee became a sensor: four minutes to report and twenty-two to contain.' } };
      state = [
        { k: 'report_time', v: '4 min median' },
        { k: 'acknowledged', v: '6 min' },
        { k: 'containment', v: '22 min' },
        { k: 'reporter_feedback', v: 'same day' }
      ];
      metrics = { time: '4 min', contain: '22 min', code: 'sensor' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

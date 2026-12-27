// المحطة 99 — مقاييس الأمن للإدارة: قرار لا لوحة ألوان.
// الفكرة: لوحة فيها 40 رسمًا مش بتوصّل قرارًا. المحطة بتوريك المقاييس اللي
// بتغيّر قرارًا: زمن الكشف، نسبة التغطية، الفجوات المفتوحة، ومخاطر لم تُعالج.
SEC.define({
  num: 99, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'مقاييس الأمن للإدارة: قرار لا لوحة ألوان', en: 'Security metrics for the board: a decision, not a dashboard' },
  subtitle: { ar: 'أربعة مقاييس تكفي', en: 'Four metrics are enough' },
  card: {
    ar: 'الإدارة مش عايزة عدد التنبيهات. عايزة تعرف: بتكتشف بسرعة قد إيه، وفين مش مغطّى، وإيه اللي مستني قرارًا وفلوسًا — وبتحسّن ولا بتسوء.',
    en: 'The board does not want an alert count. It wants to know how fast you detect, where you are blind, what is waiting on a decision and money, and whether it is improving.'
  },
  fact: {
    ar: 'أربعة مقاييس كافية: <b>زمن الكشف</b> (متوسط ووسيط)، <b>تغطية الأصول الحساسة</b> (نسبة بها ضوابط أساسية)، <b>الفجوات المفتوحة بعمرها</b> (كم واحدة أقدم من 90 يومًا)، و<b>المخاطر المقبولة بلا مالك</b>. وكل مقياس لازم يكون له اتجاه ومقارنة بالإصدار السابق.',
    en: 'Four metrics are enough: <b>detection time</b> (mean and median), <b>coverage of critical assets</b> (share with baseline controls), <b>open gaps by age</b> (how many older than 90 days), and <b>accepted risks with no owner</b>. Each needs a trend and a comparison with the previous report.'
  },
  tryThis: {
    ar: 'جرّب اللوحة المزدحمة وشوف القرار اللي بيطلع منها. بعدها فعّل الدفاع: أربعة مقاييس باتجاه وقرار مطلوب.',
    en: 'Run the crowded dashboard and see what decision comes out. Then switch the defence on: four metrics with a trend and a decision requested.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المقياس اللي مش بيغيّر قرارًا مش مقياس. <b>أربعة مقاييس باتجاه وقرار مطلوب</b> تكفي الإدارة.',
    en: '<b>Takeaway:</b> a metric that changes no decision is not a metric. <b>Four metrics with a trend and a decision request</b> are enough for the board.'
  },
  source: { label: 'NIST CSF 2.0 — measurement and reporting', url: 'https://www.nist.gov/cyberframework' },
  mitre: 'T1562',
  target: {
    name: { ar: 'تقرير الإدارة الشهري', en: 'The monthly board report' },
    url: 'gov://reporting/board',
    stack: { ar: 'لوحة 40 رسمًا بلا قرار', en: 'a dashboard of 40 charts with no decision' },
    holds: { ar: 'قرارات الاستثمار والتوظيف', en: 'investment and hiring decisions' }
  },
  control: {
    name: { ar: 'أربعة مقاييس باتجاه وقرار', en: 'Four metrics with a trend and a decision' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'كل تقرير: أربعة مقاييس، قيمة الشهر، الاتجاه، والمقارنة بالإصدار السابق، ثم سطر واحد: القرار المطلوب ومن صاحبه. ومفيش رقم بلا مصدر.',
      en: 'Each report carries four metrics with this month value, the trend and the comparison to the previous version, then one line: the decision requested and who owns it. No number without a source.'
    }
  },
  payload: {
    label: { ar: 'شكل التقرير', en: 'report shape' },
    value: 'لوحة 40 رسمًا',
    presets: [
      { label: { ar: 'لوحة 40 رسمًا', en: '40 charts' }, value: 'لوحة 40 رسمًا' },
      { label: { ar: 'أرقام بلا اتجاه', en: 'numbers, no trend' }, value: 'أرقام بلا اتجاه' },
      { label: { ar: 'أربعة مقاييس وقرار', en: 'four metrics, a decision' }, value: 'أربعة مقاييس وقرار' }
    ]
  },
  metrics: [
    { key: 'decisions', label: { ar: 'قرارات', en: 'decisions' } },
    { key: 'time', label: { ar: 'زمن الاجتماع', en: 'meeting time' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var charts = /40/.test(t), numbers = /بلا اتجاه/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'board meeting 20 minutes  ·  report: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (charts) {
        lines.push({ k: 'log', t: '41 charts  ·  8 minutes spent on the first one  ·  no decision requested' });
        lines.push({ k: 'res', t: 'board asks "are we safer than last year?"  ·  nobody can answer from the pack' });
        lines.push({ k: 'note', t: { ar: 'لوحة كبيرة بتدّي إحساس بالسيطرة، مش قرارًا. والإدارة بتسأل سؤالًا واحدًا مش موجود.', en: 'A big dashboard gives a feeling of control, not a decision. The board asks one question the pack does not answer.' } });
        verdict = { ok: true, text: { ar: '40 رسمًا وصفر قرار.', en: 'Forty charts and zero decisions.' } };
        state = [{ k: 'charts', v: '41' }, { k: 'decisions', v: '0' }, { k: 'trend', v: 'absent' }];
        metrics = { decisions: '0', time: '20 min used', code: 'noise' };
      } else if (numbers) {
        lines.push({ k: 'log', t: '12 numbers with no previous period  ·  detection time 6.4 hours' });
        lines.push({ k: 'res', t: 'board cannot tell if 6.4 hours is good, bad, or better than last quarter' });
        verdict = { ok: true, text: { ar: 'رقم بلا اتجاه مش بيقول حاجة.', en: 'A number without a trend says nothing.' } };
        state = [{ k: 'metrics', v: '12' }, { k: 'trend', v: 'none' }, { k: 'baseline', v: 'none' }];
        metrics = { decisions: '0', time: '14 min', code: 'unclear' };
      } else {
        lines.push({ k: 'log', t: 'four metrics with trend and previous period' });
        lines.push({ k: 'res', t: 'board asks two follow-ups and approves one item' });
        verdict = { ok: false, text: { ar: 'أربعة مقاييس واتجاه: القرار بقى ممكن.', en: 'Four metrics with a trend: a decision became possible.' } };
        state = [{ k: 'metrics', v: '4' }, { k: 'trend', v: 'shown' }, { k: 'decision', v: '1 approved' }];
        metrics = { decisions: '1', time: '9 min', code: 'decision' };
      }
    } else {
      lines.push({ k: 'log', t: '1 detection time  6.4h median, was 9.1h  ·  trend improving, source: SIEM query' });
      lines.push({ k: 'log', t: '2 critical-asset coverage  87%, was 71%  ·  gap: 13% of hosts without EDR' });
      lines.push({ k: 'log', t: '3 open gaps  19, of which 6 older than 90 days  ·  owners named per item' });
      lines.push({ k: 'log', t: '4 accepted risks without owner  0  ·  accepted with expiry  3' });
      lines.push({ k: 'res   decision requested: approve EDR for the remaining 13% (cost attached)  ·  owner: CISO  ·  date: 15 Feb' });
      verdict = { ok: false, text: { ar: 'أربعة أرقام باتجاه، وقرار واحد مطلوب بمالك وتاريخ.', en: 'Four numbers with a trend, and one decision requested with an owner and a date.' } };
      state = [
        { k: 'detection_time', v: '6.4h (was 9.1h)' },
        { k: 'coverage', v: '87% (was 71%)' },
        { k: 'open_gaps', v: '19, 6 older than 90d' },
        { k: 'decision', v: 'EDR for 13%, 15 Feb' }
      ];
      metrics = { decisions: '1', time: '9 min', code: 'board-ready' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

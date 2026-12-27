// المحطة 61 — خطة الاستجابة: أول عشر دقايق.
// الفكرة: قبل أي أداة، لازم تعرف: مين المسؤول، وإيه التصنيف، وإيه الخطوة الأولى.
// المحطة بتوريك الفرق بين استجابة بخطة واستجابة برد فعل.
SEC.define({
  num: 61, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'خطة الاستجابة: أول عشر دقايق', en: 'The response plan: the first ten minutes' },
  subtitle: { ar: 'مسؤول، تصنيف، وخطوة أولى', en: 'An owner, a severity, and a first step' },
  card: {
    ar: 'حادث حقيقي مش وقت للاتفاق. الخطة بتحدد مسبقًا: مين القائد، إيه مستويات الخطورة، مين بيتكلم، وإيه الخطوة الأولى لكل نوع حادث.',
    en: 'A real incident is not the time to agree on process. The plan fixes in advance: who leads, what the severity levels are, who communicates, and the first step for each incident type.'
  },
  fact: {
    ar: 'دورة الاستجابة أربع مراحل: <b>تحضير</b>، <b>كشف وتحليل</b>، <b>احتواء واستئصال واستعادة</b>، و<b>درس مستفاد</b>. التصنيف بيحدد السرعة: خطورة عالية = قائد معيّن واستدعاء فوري، خطورة منخفضة = معالجة في ساعات العمل. و<b>غياب القائد</b> أخطر من غياب الأداة.',
    en: 'The cycle has four phases: <b>prepare</b>, <b>detect and analyse</b>, <b>contain, eradicate, recover</b>, and <b>lessons learned</b>. Severity sets the pace: high means a named lead and immediate callout, low means handling in business hours. <b>A missing lead</b> is worse than a missing tool.'
  },
  tryThis: {
    ar: 'جرّب الاستجابة بدون خطة وشوف الوقت بيضيع فين. بعدها فعّل الدفاع: نفس الحادث بخطة وقائد وتصنيف.',
    en: 'Run the response with no plan and see where the time goes. Then switch the defence on: the same incident with a plan, a lead and a severity.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الخطة بتوفّر دقايق، والدقايق بتحدد حجم الحادث. <b>قائد مسمّى + تصنيف + خطوة أولى مكتوبة</b> قبل الحادث.',
    en: '<b>Takeaway:</b> the plan buys minutes, and minutes decide the size of the incident. <b>A named lead + a severity scale + a written first step</b>, agreed before the incident.'
  },
  source: { label: 'NIST SP 800-61 Rev. 2 — Incident Handling Guide', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1486',
  target: {
    name: { ar: 'فريق الاستجابة — 02:14 صباحًا', en: 'The response team — 02:14' },
    url: 'ir://plan',
    stack: { ar: 'فريق من خمسة، بلا خطة مكتوبة', en: 'a team of five with no written plan' },
    holds: { ar: 'سرعة الاحتواء', en: 'the speed of containment' }
  },
  control: {
    name: { ar: 'خطة مكتوبة بقائد وتصنيف', en: 'A written plan with a lead and severities' },
    layer: { ar: 'طبقة العمليات', en: 'the operations layer' },
    how: {
      ar: 'خطة معتمدة فيها: قائد الحادث ونائبه، أربع مستويات خطورة بمعايير، مصفوفة اتصال، وأول خطوة لكل سيناريو معروف (فدية، تسريب، حساب مخترق).',
      en: 'An approved plan with an incident lead and a deputy, four severity levels with criteria, a contact matrix, and a first step for each known scenario (ransomware, data leak, compromised account).'
    }
  },
  payload: {
    label: { ar: 'حالة الاستجابة', en: 'response state' },
    value: 'بدون خطة',
    presets: [
      { label: { ar: 'بدون خطة', en: 'no plan' }, value: 'بدون خطة' },
      { label: { ar: 'خطة بلا قائد', en: 'plan, no lead' }, value: 'خطة بلا قائد' },
      { label: { ar: 'خطة كاملة', en: 'full plan' }, value: 'خطة كاملة' }
    ]
  },
  metrics: [
    { key: 'contain', label: { ar: 'زمن الاحتواء', en: 'containment' } },
    { key: 'owner', label: { ar: 'القائد', en: 'lead' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بدون/.test(t), nolead = /بلا قائد/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'incident  ransomware detected on 3 hosts  ·  02:14  ·  on-call: 1 engineer' });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: '02:14  engineer asks in chat: who is handling this?' });
        lines.push({ k: 'log', t: '02:31  three people working on three different things, two of them on the same host' });
        lines.push({ k: 'log', t: '03:02  someone reboots a host  ·  volatile evidence lost' });
        lines.push({ k: 'res', t: 'containment at 04:40  ·  6 hosts encrypted  ·  decisions undocumented' });
        lines.push({ k: 'note', t: { ar: 'مفيش خطة يعني كل قرار بيتاخد بالتفاوض، وكل واحد فاكر إن التاني مسؤول.', en: 'No plan means every decision is negotiated, and everyone assumes someone else owns it.' } });
        verdict = { ok: true, text: { ar: 'ساعتين ونص للاحتواء، والأدلة ضاعت في الطريق.', en: 'Two and a half hours to contain, and evidence lost along the way.' } };
        state = [{ k: 'lead', v: 'nobody' }, { k: 'containment', v: '146 min' }, { k: 'hosts_encrypted', v: '6' }, { k: 'evidence', v: 'partly destroyed' }];
        metrics = { contain: '146m', owner: 'none', code: 'chaos' };
      } else {
        lines.push({ k: 'log', t: '02:14  the plan is opened  ·  severity: high  ·  but the lead is not named' });
        lines.push({ k: 'log', t: '02:40  two engineers disagree on isolation, nobody can decide' });
        lines.push({ k: 'res', t: 'containment at 03:25  ·  4 hosts encrypted' });
        verdict = { ok: true, text: { ar: 'خطة على ورق بلا قائد: القرارات اتأخرت.', en: 'A plan on paper with no lead: decisions stalled.' } };
        state = [{ k: 'lead', v: 'not assigned' }, { k: 'containment', v: '71 min' }, { k: 'hosts_encrypted', v: '4' }];
        metrics = { contain: '71m', owner: 'unclear', code: 'delayed' };
      }
    } else {
      lines.push({ k: 'log', t: '02:14  page goes to the on-call lead (named in the plan)  ·  severity: S1 (data impact, spreading)' });
      lines.push({ k: 'log', t: '02:16  lead opens the S1 runbook  ·  first step: isolate the three hosts, do not reboot' });
      lines.push({ k: 'log', t: '02:22  hosts isolated  ·  forensic image of one host started before any change' });
      lines.push({ k: 'log', t: '02:30  communications owner named: one update every 30 min to the CTO, no other channel' });
      lines.push({ k: 'res', t: 'containment at 00:19  ·  3 hosts encrypted  ·  every decision timestamped in the log' });
      verdict = { ok: false, text: { ar: 'تسعتاشر دقيقة للاحتواء، وكل قرار موثّق وله مسؤول.', en: 'Nineteen minutes to contain, every decision owned and timestamped.' } };
      state = [
        { k: 'lead', v: 'named on-call lead + deputy' },
        { k: 'severity', v: 'S1, criteria met' },
        { k: 'containment', v: '19 min' },
        { k: 'comms', v: 'single owner, 30-min cadence' }
      ];
      metrics = { contain: '19m', owner: 'named', code: 'contained' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

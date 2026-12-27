// المحطة 70 — تمرين الطاولة: التمرين أرخص من الحادث.
// الفكرة: الفريق بيكتشف ثغرات القرار في ساعة تمرين بدل حادث حقيقي.
// المحطة بتوريك إزاي تمرين واحد بيكشف: مين مش موجود، وإيه مش موثّق، وإيه مش معروف.
SEC.define({
  num: 70, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'تمرين الطاولة: التمرين أرخص من الحادث', en: 'The tabletop exercise: cheaper than the incident' },
  subtitle: { ar: 'ساعة تمرين تكشف ثلاث فجوات', en: 'One hour finds three gaps' },
  card: {
    ar: 'سيناريو على ورق: فدية انتشرت في ساعة الذروة. الفريق بيتخذ القرارات في الوقت الحقيقي، والمدير بيسجّل كل مكان اتوهوا فيه — والتصحيح بيحصل قبل الحادث.',
    en: 'A paper scenario: ransomware spreading at peak hours. The team makes decisions in real time, the facilitator records every point of hesitation, and the fixes happen before the incident.'
  },
  fact: {
    ar: 'التمرين بيكشف ثلاث فجوات مش بيكشفها أي مستند: <b>فجوة معرفة</b> (مين بيعمل إيه)، <b>فجوة تواصل</b> (مين بيتكلم مع مين وبأي قناة)، و<b>فجوة قرار</b> (مين يوقف الإنتاج؟ مين يوافق على الدفع؟). والأهم: مفيش خطر ومفيش تكلفة.',
    en: 'An exercise exposes three gaps no document shows: <b>knowledge</b> (who does what), <b>communication</b> (who talks to whom, on what channel), and <b>decision</b> (who stops production, who approves payment). And critically: no risk and no cost.'
  },
  tryThis: {
    ar: 'جرّب سيناريو بلا تمرين وشوف الأسئلة اللي هتظهر في الحادث. بعدها فعّل الدفاع: تمرين مسجَّل، فجوات مكتوبة، وبنود تصحيح.',
    en: 'Run the scenario with no exercise and see which questions surface during the real incident. Then switch the defence on: a recorded exercise, written gaps and correction items.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الخطة اللي ما اتجرّبتش مش خطة، هي نية. <b>تمرين مسجَّل بفجوات وبنود</b> بيحوّل النية لاستعداد.',
    en: '<b>Takeaway:</b> an untested plan is not a plan, it is an intention. <b>A recorded exercise with gaps and items</b> turns intention into readiness.'
  },
  source: { label: 'CISA — Tabletop Exercise Packages', url: 'https://www.cisa.gov/resources-tools/services/tabletop-exercise-packages' },
  mitre: 'T1486',
  target: {
    name: { ar: 'الفريق — سيناريو فدية', en: 'The team — a ransomware scenario' },
    url: 'ir://exercise/TTX-07',
    stack: { ar: 'ستة مشاركين، ساعتان', en: 'six participants, two hours' },
    holds: { ar: 'جاهزية الفريق', en: 'the team readiness' }
  },
  control: {
    name: { ar: 'تمرين دوري مسجَّل بفجوات وبنود', en: 'A recorded recurring exercise with gaps and items' },
    layer: { ar: 'طبقة الاستعداد', en: 'the readiness layer' },
    how: {
      ar: 'تمرين كل ستة أشهر بسيناريو جديد، مدير يسجّل كل تردّد، تقرير فيه الفجوات الثلاث، وبنود تصحيح بمالك وتاريخ تُختبر في التمرين التالي.',
      en: 'An exercise every six months with a new scenario, a facilitator recording every hesitation, a report listing the three gap types, and correction items with owners and dates, tested at the next exercise.'
    }
  },
  payload: {
    label: { ar: 'حالة التمرين', en: 'exercise state' },
    value: 'بلا تمرين',
    presets: [
      { label: { ar: 'بلا تمرين', en: 'no exercise' }, value: 'بلا تمرين' },
      { label: { ar: 'تمرين بلا تسجيل', en: 'exercise, unrecorded' }, value: 'تمرين بلا تسجيل' },
      { label: { ar: 'تمرين مسجَّل ببنود', en: 'recorded with items' }, value: 'تمرين مسجَّل' }
    ]
  },
  metrics: [
    { key: 'gaps', label: { ar: 'فجوات مكتشفة', en: 'gaps found' } },
    { key: 'items', label: { ar: 'بنود تصحيح', en: 'fix items' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا تمرين/.test(t), norec = /بلا تسجيل/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'exercise  TTX-07  ·  scenario: ransomware at 09:00 on a Monday  ·  state: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'real incident, 09:14  ·  "who calls the ISP?"  ·  nobody knows' });
        lines.push({ k: 'log', t: '09:26  "can we stop production?"  ·  three people disagree, nobody decides' });
        lines.push({ k: 'res', t: 'first hour spent on questions an exercise would have answered' });
        lines.push({ k: 'note', t: { ar: 'كل سؤال هنا كان ممكن يتسأل في تمرين بلا خطر. بدل كده اتسأل والحادث شغّال.', en: 'Every one of these questions could have been asked in a risk-free exercise. Instead they were asked live.' } });
        verdict = { ok: true, text: { ar: 'الفجوات اتكشفت في وقت الحادث.', en: 'The gaps were discovered during the incident.' } };
        state = [{ k: 'gaps_found', v: 'during the incident' }, { k: 'time_lost', v: '60+ min' }, { k: 'items', v: 'none' }];
        metrics = { gaps: 'unknown', items: '0', code: 'caught live' };
      } else {
        lines.push({ k: 'log', t: 'exercise ran  ·  good discussion  ·  nothing written down' });
        lines.push({ k: 'res', t: 'same three questions reappear at the next real incident' });
        verdict = { ok: true, text: { ar: 'تمرين بلا تسجيل: الفجوات اتكشفت وضاعت.', en: 'An unrecorded exercise: gaps found and lost.' } };
        state = [{ k: 'gaps_found', v: '3 (verbal)' }, { k: 'recorded', v: 'no' }, { k: 'items', v: '0' }];
        metrics = { gaps: '3 (lost)', items: '0', code: 'forgotten' };
      }
    } else {
      lines.push({ k: 'log', t: 'TTX-07  ·  6 participants  ·  facilitator logs every hesitation with a timestamp' });
      lines.push({ k: 'log', t: 'gap 1 (knowledge)  09:14  nobody knew who contacts the ISP  ·  4 min lost' });
      lines.push({ k: 'log', t: 'gap 2 (communication)  09:26  two teams used different channels, updates contradicted' });
      lines.push({ k: 'log', t: 'gap 3 (decision)  09:40  no named authority to stop production' });
      lines.push({ k: 'res', t: '3 gaps documented  ·  5 fix items with owners and dates  ·  re-test at TTX-08' });
      verdict = { ok: false, text: { ar: 'ثلاث فجوات مكتشفة بلا خطر، وخمس بنود تصحيح بمالك.', en: 'Three gaps found at no risk, and five fix items with owners.' } };
      state = [
        { k: 'gaps', v: '3 (knowledge, comms, decision)' },
        { k: 'items', v: '5, owned and dated' },
        { k: 'retest', v: 'at the next exercise' },
        { k: 'cost', v: 'two hours, no risk' }
      ];
      metrics = { gaps: '3', items: '5', code: 'documented' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

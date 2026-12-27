// المحطة 97 — برنامج التوعية: قياس السلوك لا عدد المحاضرات.
// الفكرة: التوعية بتتقاس بنسبة الإبلاغ ومعدل النقر مع الوقت، لا بعدد الجلسات.
// المحطة بتقارن برنامجًا شكليًا ببرنامج قائم على القياس.
SEC.define({
  num: 97, cat: 'human', icon: SEC.ICON.human,
  title: { ar: 'التوعية: قياس السلوك لا عدد المحاضرات', en: 'Awareness: measure behaviour, not sessions delivered' },
  subtitle: { ar: 'نسبة الإبلاغ هي المقياس', en: 'The report rate is the metric' },
  card: {
    ar: 'برنامج فيه محاضرة سنوية واختبار بسيط مش بيغيّر سلوكًا. البرنامج اللي بيقيس معدل النقر ومعدل الإبلاغ، وبيستخدم محاكاة واقعية وملاحظات سريعة، هو اللي بيحرّك الأرقام.',
    en: 'A programme with one annual talk and a quiz changes nothing. One that measures click and report rates, uses realistic simulations and quick feedback is the one that moves the numbers.'
  },
  fact: {
    ar: 'ثلاثة مقاييس تكفي: <b>معدل النقر</b> (بينزل)، <b>معدل الإبلاغ</b> (بيطلع)، و<b>زمن الإبلاغ</b> (بيقل). ومعاها <b>معدل تكرار الوقوع</b> لنفس الشخص — لأن التوعية مش عقاب، لكن المتابعة الشخصية للأفراد المتكررين هي اللي بتنفع. و<b>الإبلاغ لازم يبقى سهل**</b>: زر واحد، ومفيش لوم.',
    en: 'Three metrics are enough: the <b>click rate</b> (down), the <b>report rate</b> (up), and the <b>time to report</b> (down). Add the <b>repeat rate</b> per person, because awareness is not punishment, and personal follow-up with repeat clickers is what works. Reporting must be <b>easy</b>: one button, no blame.'
  },
  tryThis: {
    ar: 'قارن البرنامجين بعد سنة. بعدها فعّل الدفاع: محاكاة دورية، إبلاغ بضغطة، ومتابعة للأفراد.',
    en: 'Compare the two programmes after a year. Then switch the defence on: recurring simulation, one-click reporting and individual follow-up.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التوعية مش حدث، هي قياس مستمر. <b>معدل إبلاغ عالي وزمن قصير</b> أفضل من أي محاضرة.',
    en: '<b>Takeaway:</b> awareness is not an event, it is continuous measurement. <b>A high report rate and a short report time</b> beat any lecture.'
  },
  source: { label: 'NIST SP 800-50 — Building an IT Security Awareness and Training Program', url: 'https://csrc.nist.gov/pubs/sp/800/50/final' },
  mitre: 'T1566',
  target: {
    name: { ar: 'برنامج التوعية', en: 'The awareness programme' },
    url: 'hr://awareness',
    stack: { ar: 'محاضرة سنوية واختبار', en: 'one annual talk and a quiz' },
    holds: { ar: 'سلوك الموظف أمام رسالة مشبوهة', en: 'how employees behave with a suspicious message' }
  },
  control: {
    name: { ar: 'قياس سلوكي ومحاكاة دورية', en: 'Behaviour metrics with recurring simulation' },
    layer: { ar: 'طبقة البشر', en: 'the human layer' },
    how: {
      ar: 'محاكاة كل شهرين بأنماط مختلفة، زر إبلاغ في البريد، تغذية راجعة فورية للموظف بعد النقر (تدريب قصير لا عقاب)، ومتابعة شخصية للمتكررين، وتقرير ربع سنوي بالمقاييس الثلاثة.',
      en: 'Simulation every two months with varied patterns, a report button in the mail client, instant feedback after a click (short coaching, not punishment), personal follow-up for repeat clickers, and a quarterly report with the three metrics.'
    }
  },
  payload: {
    label: { ar: 'نوع البرنامج', en: 'programme type' },
    value: 'محاضرة سنوية',
    presets: [
      { label: { ar: 'محاضرة سنوية', en: 'annual talk' }, value: 'محاضرة سنوية' },
      { label: { ar: 'محاكاة بلا إبلاغ', en: 'simulation, no reporting' }, value: 'محاكاة بلا إبلاغ' },
      { label: { ar: 'قياس ومتابعة', en: 'measurement and follow-up' }, value: 'قياس ومتابعة' }
    ]
  },
  metrics: [
    { key: 'click', label: { ar: 'معدل النقر', en: 'click rate' } },
    { key: 'report', label: { ar: 'معدل الإبلاغ', en: 'report rate' } },
    { key: 'code', label: { ar: 'بعد سنة', en: 'after a year' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var talk = /محاضرة/.test(t), sim = /بلا إبلاغ/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'awareness programme  ·  type: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (talk) {
        lines.push({ k: 'log', t: 'annual session attended by 92%  ·  quiz passed by 88%' });
        lines.push({ k: 'log', t: 'simulation 6 months later  ·  click rate 34%  ·  report rate 4%' });
        lines.push({ k: 'res', t: 'attendance is high, behaviour unchanged  ·  average report time 9 hours' });
        lines.push({ k: 'note', t: { ar: 'الحضور مقياس للبرنامج، مش للسلوك. الاختبار بيقيس الذاكرة، مش القرار.', en: 'Attendance measures the programme, not behaviour. A quiz measures memory, not decisions.' } });
        verdict = { ok: true, text: { ar: 'حضور عالي وسلوك ثابت: 34% نقر و4% إبلاغ.', en: 'High attendance, unchanged behaviour: 34% click, 4% report.' } };
        state = [{ k: 'click_rate', v: '34%' }, { k: 'report_rate', v: '4%' }, { k: 'report_time', v: '9 hours' }];
        metrics = { click: '34%', report: '4%', code: 'unchanged' };
      } else if (sim) {
        lines.push({ k: 'log', t: 'simulations every 2 months  ·  click rate 21%  ·  but no report button and no feedback' });
        lines.push({ k: 'res', t: 'clicks are counted, nobody learns  ·  reported messages: 2% (users forward to a colleague)' });
        verdict = { ok: true, text: { ar: 'محاكاة بلا إبلاغ ولا تغذية راجعة: بتقيس وبتسيب.', en: 'Simulation without reporting or feedback: it measures and leaves it there.' } };
        state = [{ k: 'click_rate', v: '21%' }, { k: 'report_rate', v: '2%' }, { k: 'feedback', v: 'none' }];
        metrics = { click: '21%', report: '2%', code: 'half' };
      } else {
        lines.push({ k: 'log', t: 'report button in the mail client  ·  one click  ·  no blame  ·  auto-reply thanks the reporter' });
        lines.push({ k: 'log', t: 'simulation every 2 months  ·  click rate 9%  ·  report rate 46%  ·  median report time 6 minutes' });
        lines.push({ k: 'res', t: 'repeat clickers (11 people) get a 5-minute coaching call, not a sanction' });
        verdict = { ok: false, text: { ar: 'السلوك اتغيّر: النقر نزل والإبلاغ طلع والزمن قصُر.', en: 'Behaviour changed: clicks down, reports up, time down.' } };
        state = [
          { k: 'click_rate', v: '9% (was 34%)' },
          { k: 'report_rate', v: '46%' },
          { k: 'report_time', v: '6 minutes' },
          { k: 'repeat_clickers', v: '11, coached' }
        ];
        metrics = { click: '9%', report: '46%', code: 'improved' };
      }
    } else {
      lines.push({ k: 'log', t: 'quarterly report  ·  click 9%  ·  report 46%  ·  median report 6 min  ·  repeat 11' });
      lines.push({ k: 'log', t: 'feedback loop  click → 40-second coaching card  ·  report → thank-you and outcome' });
      lines.push({ k: 'log', t: 'content  rotated by role: finance gets invoice fraud, engineering gets repo access' });
      lines.push({ k: 'res   one real campaign was caught by an employee report before any click' });
      lines.push({ k: 'siem   report volume is monitored: a drop means the button or the culture broke' });
      verdict = { ok: false, text: { ar: 'البرنامج بقى حلقة تعلّم، والمقياس بقى سلوكًا لا حضورًا.', en: 'The programme became a learning loop, and the metric became behaviour, not attendance.' } };
      state = [
        { k: 'click_rate', v: '9%' },
        { k: 'report_rate', v: '46%' },
        { k: 'report_time', v: '6 min median' },
        { k: 'real_catch', v: '1 campaign caught by a report' }
      ];
      metrics = { click: '9%', report: '46%', code: 'sustained' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

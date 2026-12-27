// المحطة 68 — تقرير الحادث: مكتوب لثلاثة قرّاء مختلفين.
// الفكرة: التقرير بيقراه المدير التقني والقانوني والعميل. كل واحد محتاج مستوى مختلف.
// المحطة بتوريك إزاي التقرير اللي بيفصل الجمهور بيفشل.
SEC.define({
  num: 68, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'تقرير الحادث: مكتوب لثلاثة قرّاء', en: 'The incident report: written for three readers' },
  subtitle: { ar: 'ملخص تنفيذي، تفاصيل تقنية، وسجل قانوني', en: 'Executive summary, technical detail, legal record' },
  card: {
    ar: 'المدير عايز: إيه اللي حصل، وأثره، وإيه اللي اتوقف. المهندس عايز: الأدلة والخطوات. والقانوني عايز: التواريخ والحفظ والالتزامات. تقرير واحد لكلهم بيفشل مع كلهم.',
    en: 'The executive wants what happened, its impact and what stopped. The engineer wants evidence and steps. Legal wants dates, custody and obligations. One report for all three fails all three.'
  },
  fact: {
    ar: 'التقرير الجيد فيه أقسام منفصلة: <b>ملخص</b> بلا مصطلحات، <b>خط زمني</b> بالتواريخ، <b>تحليل تقني</b> بالأدلة، <b>الأثر</b> (بيانات، أنظمة، عملاء)، <b>الإجراءات</b> المتخذة، و<b>ما تبقّى</b>. وفيه قاعدة واحدة: كل ادعاء له دليل أو مكتوب جنبه «تقدير».',
    en: 'A good report has separate parts: a <b>summary</b> with no jargon, a <b>timeline</b> with dates, a <b>technical analysis</b> with evidence, the <b>impact</b> (data, systems, customers), the <b>actions</b> taken, and <b>what remains</b>. One rule: every claim carries evidence or is marked as an estimate.'
  },
  tryThis: {
    ar: 'جرّب تقريرًا واحدًا للكل وشوف القرّاء الثلاثة بيسألوا إيه. بعدها فعّل الدفاع: تقرير بأقسام، وكل ادعاء بدليله.',
    en: 'Run one report for everyone and see what each reader asks. Then switch the defence on: a report with sections, and evidence behind every claim.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التقرير أداة قرار. <b>ملخص بلا مصطلحات + خط زمني + دليل لكل ادعاء</b> هو اللي بيخلي القرار ممكن.',
    en: '<b>Takeaway:</b> the report is a decision tool. <b>A jargon-free summary + a timeline + evidence for every claim</b> is what makes a decision possible.'
  },
  source: { label: 'NIST SP 800-61 Rev. 2 — Incident reporting', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1486',
  target: {
    name: { ar: 'تقرير حادث INC-2291', en: 'Incident report INC-2291' },
    url: 'ir://reports/INC-2291',
    stack: { ar: 'حادث فدية على 3 أجهزة', en: 'ransomware on three hosts' },
    holds: { ar: 'قرار الإدارة والتزامها القانوني', en: 'the management decision and the legal duty' }
  },
  control: {
    name: { ar: 'تقرير بأقسام ودليل لكل ادعاء', en: 'A sectioned report with evidence per claim' },
    layer: { ar: 'طبقة العمليات', en: 'the operations layer' },
    how: {
      ar: 'قالب ثابت: ملخص من صفحة، خط زمني، تحليل تقني مرجوع للأدلة، أثر مُقاس، إجراءات، وما تبقّى. ومراجعة قانونية قبل الإرسال لأي طرف خارجي.',
      en: 'A fixed template: one-page summary, timeline, technical analysis referenced to evidence, measured impact, actions taken, and what remains, with legal review before anything goes outside.'
    }
  },
  payload: {
    label: { ar: 'شكل التقرير', en: 'report shape' },
    value: 'تقرير واحد للكل',
    presets: [
      { label: { ar: 'تقرير واحد للكل', en: 'one report for all' }, value: 'تقرير واحد للكل' },
      { label: { ar: 'ملخص + تفاصيل', en: 'summary + detail' }, value: 'ملخص + تفاصيل' },
      { label: { ar: 'أقسام كاملة بأدلة', en: 'full sections with evidence' }, value: 'أقسام كاملة' }
    ]
  },
  metrics: [
    { key: 'pages', label: { ar: 'صفحات', en: 'pages' } },
    { key: 'claims', label: { ar: 'ادعاءات بدليل', en: 'claims evidenced' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var one = /واحد للكل/.test(t), two = /ملخص/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'report  INC-2291  ·  readers: CTO, IR engineer, legal  ·  shape: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (one) {
        lines.push({ k: 'log', t: 'report  22 pages, technical only  ·  no summary, no impact section' });
        lines.push({ k: 'res', t: 'CTO asks "was customer data taken?"  ·  answer is in page 17, in tool output' });
        lines.push({ k: 'log', t: 'legal asks for the collection dates  ·  they are not in the report at all' });
        lines.push({ k: 'note', t: { ar: 'التقرير فيه كل التفاصيل ومفيش قرار. القارئ اللي مش تقني مش هيلاقي إجابته.', en: 'The report holds every detail and no decision. The non-technical reader will not find their answer.' } });
        verdict = { ok: true, text: { ar: 'تقرير تفصيلي بلا ملخص: كل قارئ خرج بلا إجابة.', en: 'A detailed report with no summary: every reader left without an answer.' } };
        state = [{ k: 'summary', v: 'none' }, { k: 'impact', v: 'buried' }, { k: 'legal_dates', v: 'absent' }];
        metrics = { pages: '22', claims: 'unclear', code: 'unusable' };
      } else {
        lines.push({ k: 'log', t: 'report  4-page summary + 18 pages of technical detail' });
        lines.push({ k: 'res', t: 'CTO satisfied  ·  engineer satisfied  ·  legal still asks for custody and notification duties' });
        verdict = { ok: false, text: { ar: 'أفضل بكتير، لكن الالتزام القانوني مش مغطّى.', en: 'Much better, but the legal duty is not covered.' } };
        state = [{ k: 'summary', v: 'yes' }, { k: 'impact', v: 'stated, not measured' }, { k: 'legal', v: 'missing' }];
        metrics = { pages: '22', claims: 'partly', code: 'partial' };
      }
    } else {
      lines.push({ k: 'log', t: 'section 1  summary (1 page): what happened, impact, what stopped it, what remains' });
      lines.push({ k: 'log', t: 'section 2  timeline: 01:12 first attempt → 01:21 persistence → 02:22 containment' });
      lines.push({ k: 'log', t: 'section 3  technical: each claim referenced to evidence EV-011…EV-016 with hashes' });
      lines.push({ k: 'log', t: 'section 4  impact: 412 files, 3 hosts, no customer database touched (verified against backup diff)' });
      lines.push({ k: 'log', t: 'section 5  legal: custody chain, notification assessment, retention of evidence' });
      lines.push({ k: 'res', t: 'three readers, three answers, one document  ·  14 claims, 14 evidence references' });
      verdict = { ok: false, text: { ar: 'كل قارئ لقى إجابته، وكل ادعاء وراه دليل.', en: 'Every reader found their answer, and every claim has evidence behind it.' } };
      state = [
        { k: 'summary', v: '1 page, no jargon' },
        { k: 'impact', v: 'measured: 412 files, 3 hosts, no customer data' },
        { k: 'claims', v: '14, all referenced' },
        { k: 'legal', v: 'custody + notification assessment' }
      ];
      metrics = { pages: '9', claims: '14 of 14', code: 'decision-ready' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

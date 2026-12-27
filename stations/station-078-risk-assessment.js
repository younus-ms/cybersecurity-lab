// المحطة 78 — تقييم المخاطر: الاحتمال × الأثر × جودة الدليل.
// الفكرة: سجل مخاطر بلا معايير بيبقى رأيًا. المحطة بتوريك إزاي معايير مكتوبة
// بتحوّل النقاش إلى قرار قابل للمراجعة، وإزاي «خطر مقبول» بلا مالك بيفضل مفتوحًا.
SEC.define({
  num: 78, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'تقييم المخاطر: معايير مكتوبة مش رأي', en: 'Risk assessment: written criteria, not opinion' },
  subtitle: { ar: 'احتمال × أثر × جودة الدليل', en: 'Likelihood × impact × evidence quality' },
  card: {
    ar: 'لما كل واحد يقيّم «عالي» و«منخفض» بمزاجه، السجل بيبقى بلا معنى. المعايير المكتوبة (احتمال 1-5 بوصف، أثر 1-5 بوصف) بتخلي القرار قابلًا للمراجعة.',
    en: 'When everyone rates high and low by feel, the register means nothing. Written criteria (likelihood 1-5 with descriptions, impact 1-5 with descriptions) make the decision reviewable.'
  },
  fact: {
    ar: 'التقييم محتاج: <b>أصل</b> (إيه اللي بنحميه)، <b>تهديد</b> (مين وليه)، <b>ثغرة</b> (إيه الناقص)، <b>احتمال</b> و<b>أثر</b> بمعايير، و<b>معالجة</b> (تخفيف، نقل، تجنّب، قبول) بمالك وتاريخ. والقبول بلا مالك وتاريخ مش قرار، هو نسيان موثّق.',
    en: 'An assessment needs: an <b>asset</b> (what is protected), a <b>threat</b> (who and why), a <b>weakness</b> (what is missing), <b>likelihood</b> and <b>impact</b> against criteria, and a <b>treatment</b> (mitigate, transfer, avoid, accept) with an owner and a date. Acceptance without an owner and a date is not a decision, it is documented neglect.'
  },
  tryThis: {
    ar: 'جرّب التقييم بالحدس وشوف السجل بيقول إيه بعد سنة. بعدها فعّل الدفاع: معايير مكتوبة ومالك لكل معالجة.',
    en: 'Assess by gut feel and see what the register says a year later. Then switch the defence on: written criteria and an owner per treatment.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> سجل المخاطر أداة قرار لما يبقى له <b>معايير ومالك</b>. القبول بلا مالك هو الخطر نفسه.',
    en: '<b>Takeaway:</b> a risk register is a decision tool when it has <b>criteria and owners</b>. Acceptance without an owner is the risk itself.'
  },
  source: { label: 'NIST SP 800-30 — Guide for Conducting Risk Assessments', url: 'https://csrc.nist.gov/pubs/sp/800/30/r1/final' },
  mitre: 'T1562',
  target: {
    name: { ar: 'سجل المخاطر', en: 'The risk register' },
    url: 'gov://risks/register',
    stack: { ar: '62 خطرًا بلا معايير', en: '62 risks with no criteria' },
    holds: { ar: 'قرارات الاستثمار الأمني', en: 'security investment decisions' }
  },
  control: {
    name: { ar: 'معايير مكتوبة ومالك لكل معالجة', en: 'Written criteria and an owner per treatment' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'مصفوفة احتمال/أثر بوصف لكل درجة، وكل خطر له مالك ومعالجة وتاريخ مراجعة، والقبول بيتم من مالك المخاطر بمبرر مكتوب وتاريخ انتهاء.',
      en: 'A likelihood/impact matrix with a description per level, an owner, a treatment and a review date for each risk, and acceptance granted by the risk owner with a written reason and an expiry date.'
    }
  },
  payload: {
    label: { ar: 'طريقة التقييم', en: 'assessment method' },
    value: 'بلا معايير',
    presets: [
      { label: { ar: 'بلا معايير', en: 'no criteria' }, value: 'بلا معايير' },
      { label: { ar: 'معايير بلا مالكين', en: 'criteria, no owners' }, value: 'معايير بلا مالكين' },
      { label: { ar: 'معايير ومالكون', en: 'criteria and owners' }, value: 'معايير ومالكون' }
    ]
  },
  metrics: [
    { key: 'risks', label: { ar: 'مخاطر', en: 'risks' } },
    { key: 'owned', label: { ar: 'بمالك', en: 'owned' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا معايير/.test(t), noowner = /بلا مالكين/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'register  62 risks  ·  method: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'scores assigned by whoever filled the row  ·  "high" used for 41 of 62 risks' });
        lines.push({ k: 'res', t: 'no ranking possible  ·  budget goes to the loudest team' });
        lines.push({ k: 'log', t: 'risk 14 (admin access, no MFA) rated medium by one team, critical by another' });
        verdict = { ok: true, text: { ar: 'بلا معايير: السجل رأي مش تقييم.', en: 'No criteria: the register is opinion, not assessment.' } };
        state = [{ k: 'criteria', v: 'none' }, { k: 'rated_high', v: '41 of 62' }, { k: 'ranking', v: 'impossible' }];
        metrics = { risks: '62', owned: '0', code: 'opinion' };
      } else {
        lines.push({ k: 'log', t: 'matrix defined 1-5  ·  risk 14 scored 4x5 = 20 (critical)  ·  consistent across teams' });
        lines.push({ k: 'res', t: 'ranking works, but 38 risks have no owner and no treatment date' });
        verdict = { ok: true, text: { ar: 'التقييم بقى موضوعيًا، والمعالجة لسه بلا مسؤول.', en: 'Assessment is objective; treatment has no owner.' } };
        state = [{ k: 'criteria', v: '1-5 matrix' }, { k: 'unowned', v: '38' }, { k: 'review_dates', v: 'missing' }];
        metrics = { risks: '62', owned: '24', code: 'unowned' };
      }
    } else {
      lines.push({ k: 'log', t: 'criteria  likelihood 1-5 and impact 1-5, each level described in words and approved' });
      lines.push({ k: 'log', t: 'risk 14  admin access without MFA  ·  L4 I5 = 20  ·  owner: head of platform' });
      lines.push({ k: 'log', t: 'treatment  mitigate: MFA on all admin paths  ·  due 20 Jan  ·  evidence: policy + config export' });
      lines.push({ k: 'log', t: 'accepted risks  3, each with a written reason, an owner and an expiry date' });
      lines.push({ k: 'res   quarterly review  ·  every treatment checked for evidence, not just for status' });
      verdict = { ok: false, text: { ar: 'كل خطر له درجة ومالك ومعالجة بتاريخ، والقبول مكتوب ومؤقت.', en: 'Every risk has a score, an owner, a dated treatment, and acceptance is written and time-limited.' } };
      state = [
        { k: 'criteria', v: 'approved 1-5 matrix' },
        { k: 'owned', v: '62 of 62' },
        { k: 'treatments_dated', v: '59 mitigate, 3 accepted (dated)' },
        { k: 'review', v: 'quarterly, evidence checked' }
      ];
      metrics = { risks: '62', owned: '62', code: 'managed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

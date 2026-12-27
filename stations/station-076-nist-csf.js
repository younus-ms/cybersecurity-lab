// المحطة 76 — NIST CSF 2.0: ست وظائف وملف تعريفي.
// الفكرة: الإطار مش قائمة، هو طريقة تقيس بيها النضج: حاكم، تعرّف، تحمي، تكشف، تستجيب، تتعافى.
// المحطة بتوريك إزاي ملف تعريفي (Profile) بيكشف الفجوة الحقيقية.
SEC.define({
  num: 76, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'NIST CSF 2.0: ست وظائف وملف تعريفي', en: 'NIST CSF 2.0: six functions and a profile' },
  subtitle: { ar: 'الحاكم بقى وظيفة مستقلة', en: 'Govern is now its own function' },
  card: {
    ar: 'الإطار ست وظائف: حاكم (Govern)، تعرّف (Identify)، تحمي (Protect)، تكشف (Detect)، تستجيب (Respond)، تتعافى (Recover). والملف التعريفي بيقارن «الوضع الحالي» بـ«الوضع المستهدف» ويطلّع الفجوة.',
    en: 'Six functions: Govern, Identify, Protect, Detect, Respond, Recover. A profile compares the current state with the target state and shows the gap.'
  },
  fact: {
    ar: 'إصدار 2.0 ضاف <b>Govern</b> كوظيفة كاملة (سياسة، أدوار، مخاطر سلسلة التوريد)، ووسّع <b>Identify</b> لإدارة الأصول والمخاطر. الملف التعريفي مش تقرير: هو مقارنة قابلة للقياس بين الحالي والمستهدف، لكل وظيفة بدرجة ومبرر.',
    en: 'Version 2.0 added <b>Govern</b> as a full function (policy, roles, supply-chain risk) and widened <b>Identify</b> for asset and risk management. A profile is not a report: it is a measurable comparison of current against target, scored per function with a rationale.'
  },
  tryThis: {
    ar: 'اختر الملف الحالي وشوف الفجوة فين. بعدها فعّل الدفاع: ملف تعريفي بدرجات ومبررات وخطة سدّ فجوة.',
    en: 'Choose the current profile and see where the gap sits. Then switch the defence on: a scored profile with rationales and a gap-closing plan.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الإطار بيفيد لما يبقى <b>قياسًا</b>، لا شعارًا على الموقع. <b>ملف تعريفي بدرجات وخطة</b> هو الاستخدام الصحيح.',
    en: '<b>Takeaway:</b> the framework helps when it becomes <b>a measurement</b>, not a badge on a website. <b>A scored profile with a plan</b> is the correct use.'
  },
  source: { label: 'NIST Cybersecurity Framework 2.0', url: 'https://www.nist.gov/cyberframework' },
  mitre: 'T1562',
  target: {
    name: { ar: 'برنامج الأمن — الملف التعريفي', en: 'The security programme — its profile' },
    url: 'gov://csf/profile',
    stack: { ar: 'إطار مذكور بلا قياس', en: 'the framework named, never measured' },
    holds: { ar: 'معرفة أين الفجوة فعلًا', en: 'knowing where the gap really is' }
  },
  control: {
    name: { ar: 'ملف تعريفي مقيس بخطة', en: 'A measured profile with a plan' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'لكل وظيفة: درجة حالية ودرجة مستهدفة ومبرر، والفجوة بتتحول لبنود بمالك وتاريخ، والمراجعة سنوية مع مقارنة بالإصدار السابق.',
      en: 'Per function: a current score, a target score and a rationale; each gap becomes an item with an owner and a date, reviewed annually against the previous version.'
    }
  },
  payload: {
    label: { ar: 'حالة الملف', en: 'profile state' },
    value: 'بلا قياس',
    presets: [
      { label: { ar: 'بلا قياس', en: 'no measurement' }, value: 'بلا قياس' },
      { label: { ar: 'قياس بلا أهداف', en: 'measured, no targets' }, value: 'قياس بلا أهداف' },
      { label: { ar: 'حالي ومستهدف', en: 'current and target' }, value: 'حالي ومستهدف' }
    ]
  },
  metrics: [
    { key: 'measured', label: { ar: 'وظائف مقيسة', en: 'functions scored' } },
    { key: 'gaps', label: { ar: 'فجوات مفتوحة', en: 'open gaps' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا قياس/.test(t), notarget = /بلا أهداف/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'csf 2.0  ·  six functions  ·  profile: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'website says "aligned with NIST CSF"  ·  no profile, no scores, no owner' });
        lines.push({ k: 'res', t: 'board asks "how mature are we?"  ·  no answer exists' });
        lines.push({ k: 'note', t: { ar: 'الإطار مذكور بلا قياس = شعار. القيمة كلها في المقارنة.', en: 'The framework named without measurement is a badge. All the value is in the comparison.' } });
        verdict = { ok: true, text: { ar: 'ست وظائف بلا درجة واحدة: مفيش قياس.', en: 'Six functions and not one score: no measurement.' } };
        state = [{ k: 'profile', v: 'none' }, { k: 'scored', v: '0 of 6' }, { k: 'owner', v: 'none' }];
        metrics = { measured: '0', gaps: 'unknown', code: 'badge' };
      } else {
        lines.push({ k: 'log', t: 'current state scored for all six functions  ·  no target defined' });
        lines.push({ k: 'res', t: 'scores exist but nothing to compare them to  ·  "are we good?" is still unanswerable' });
        verdict = { ok: true, text: { ar: 'قياس بلا هدف: مفيش فجوة تُدار.', en: 'Measured with no target: no gap to manage.' } };
        state = [{ k: 'profile', v: 'current only' }, { k: 'scored', v: '6 of 6' }, { k: 'target', v: 'none' }];
        metrics = { measured: '6', gaps: 'undefined', code: 'aimless' };
      }
    } else {
      lines.push({ k: 'log', t: 'current vs target  ·  Govern 2.1 → 3.0  ·  Identify 3.0 → 3.0' });
      lines.push({ k: 'log', t: 'Protect 2.6 → 3.5  ·  Detect 1.8 → 3.0  ·  Respond 2.2 → 3.0  ·  Recover 1.5 → 3.0' });
      lines.push({ k: 'res', t: 'largest gaps: Detect (1.2) and Recover (1.5)  ·  both mapped to owned items with dates' });
      lines.push({ k: 'log', t: 'rationale  Detect 1.8: no log coverage on 291 hosts; Recover 1.5: backups never restore-tested' });
      lines.push({ k: 'siem   quarterly review compares scores with the previous version and reports the trend to the board' });
      verdict = { ok: false, text: { ar: 'الفجوة اتحوّلت لخطة: الكشف والتعافي هما الأولوية.', en: 'The gap became a plan: detection and recovery are the priority.' } };
      state = [
        { k: 'functions_scored', v: '6 of 6' },
        { k: 'largest_gap', v: 'Recover 1.5 → 3.0' },
        { k: 'items', v: '11, owned and dated' },
        { k: 'review', v: 'quarterly, trend reported' }
      ];
      metrics = { measured: '6', gaps: '11 items', code: 'planned' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

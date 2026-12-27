// المحطة 56 — فرز التنبيهات: القرار في أول دقيقة.
// الفكرة: المحلل بياخد تنبيه غامض وعنده دقايق يقرر: حقيقي ولا ضوضاء؟ المحطة بتوريك
// إزاي السياق (مصدر، حساب، جهاز، تاريخ) بيحوّل التنبيه لقرار، وإزاي القرار الغلط بيكلّف.
SEC.define({
  num: 56, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'فرز التنبيه: القرار في أول دقيقة', en: 'Alert triage: the first-minute decision' },
  subtitle: { ar: 'حقيقي ولا ضوضاء، وبأي دليل', en: 'Real or noise, and on what evidence' },
  card: {
    ar: 'التنبيه بيقول «دخول مشبوه». الفرز هو إنك تجمع أربع حقائق بسرعة: مين المصدر، مين الحساب، إيه حالة الجهاز، وفيه إيه قبل كده. القرار بيتكتب مع دليله.',
    en: 'The alert says "suspicious sign-in". Triage means gathering four facts fast: who is the source, which account, what is the device posture, and what happened before. The decision is recorded with its evidence.'
  },
  fact: {
    ar: 'الفرز مش تخمين: هو <b>قرار موثّق</b>. كل تنبيه بيتقفل بواحد من ثلاثة: حقيقي (يتحوّل لحادث)، إيجابي كاذب (يتقفل مع سبب)، أو مشروع مؤكد (يتقفل مع مصدر السماح). والأهم: <b>التنبيه اللي بيتقفل غلط بيرجع تاني بعد أسبوع بشكل أكبر</b>.',
    en: 'Triage is not guessing: it is a <b>documented decision</b>. Every alert closes as one of three: true positive (becomes an incident), false positive (closed with a reason), or confirmed legitimate (closed with the allow evidence). And critically: <b>an alert closed wrongly comes back a week later, larger</b>.'
  },
  tryThis: {
    ar: 'جرّب القرار المتسرّع وشوف النتيجة بعد أسبوع. بعدها فعّل الدفاع: نفس التنبيه بيتفتح بسياق كامل وقرار موثّق.',
    en: 'Try the rushed decision and see the outcome a week later. Then switch the defence on: the same alert opens with full context and a recorded decision.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الفرز قرار مكتوب بدليله. <b>سياق تلقائي + معايير واضحة + تسجيل السبب</b> بيمنع إغلاق الحادث الحقيقي كضوضاء.',
    en: '<b>Takeaway:</b> triage is a written decision with its evidence. <b>Automatic context + clear criteria + recording the reason</b> stops a real incident being closed as noise.'
  },
  source: { label: 'NIST SP 800-61 — Computer Security Incident Handling Guide', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1078',
  target: {
    name: { ar: 'قائمة التنبيهات — تنبيه واحد', en: 'The alert queue — one alert' },
    url: 'soc://queue/INC-new',
    stack: { ar: 'تنبيه بلا سياق مضاف', en: 'an alert with no added context' },
    holds: { ar: 'قرار المحلل في أول دقيقة', en: 'the analyst decision in the first minute' }
  },
  control: {
    name: { ar: 'سياق تلقائي وقرار موثّق', en: 'Automatic context and a recorded decision' },
    layer: { ar: 'طبقة العمليات', en: 'the operations layer' },
    how: {
      ar: 'كل تنبيه بيتفتح ومعه: سمعة المصدر، تاريخ الحساب، حالة الجهاز (مُدار؟ محدّث؟)، وأحداث آخر 24 ساعة. والإغلاق بيتطلب اختيار سبب من قائمة، فمفيش إغلاق صامت.',
      en: 'Every alert opens with source reputation, account history, device posture (managed? patched?) and the last 24 hours of events. Closing requires picking a reason from a list, so there is no silent closure.'
    }
  },
  payload: {
    label: { ar: 'طريقة الفرز', en: 'triage method' },
    value: 'قرار متسرّع',
    presets: [
      { label: { ar: 'قرار متسرّع', en: 'rushed decision' }, value: 'قرار متسرّع' },
      { label: { ar: 'سياق يدوي', en: 'manual context' }, value: 'سياق يدوي' },
      { label: { ar: 'سياق تلقائي كامل', en: 'full auto context' }, value: 'سياق تلقائي كامل' }
    ]
  },
  metrics: [
    { key: 'time', label: { ar: 'الوقت', en: 'time' } },
    { key: 'decision', label: { ar: 'القرار', en: 'decision' } },
    { key: 'code', label: { ar: 'بعد أسبوع', en: 'a week later' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var rushed = /متسرّع/.test(t), full = /تلقائي/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'alert  "suspicious sign-in"  user m.salem  src 203.0.113.44  result success' });

    if (!p.defended) {
      if (rushed) {
        lines.push({ k: 'log', t: 'analyst  sees a foreign IP, closes as false positive, reason: "user travels"' });
        lines.push({ k: 'res', t: 'closed in 40 seconds  ·  no source reputation, no device check, no history' });
        lines.push({ k: 'log', t: '+7 days  same source → 4 more accounts → ransomware on one host' });
        lines.push({ k: 'note', t: { ar: 'التنبيه كان صح. الإغلاق السريع حوّل حادثًا صغيرًا لحادث كبير بعد أسبوع.', en: 'The alert was right. The fast closure turned a small incident into a large one a week later.' } });
        verdict = { ok: true, text: { ar: 'إغلاق بلا دليل: الحادث رجع أكبر.', en: 'Closed without evidence: the incident came back larger.' } };
        state = [{ k: 'closed_as', v: 'false positive' }, { k: 'evidence', v: 'none' }, { k: 'reopened', v: 'yes, +7 days, 5x scope' }];
        metrics = { time: '40s', decision: 'false positive', code: 'returned' };
      } else {
        lines.push({ k: 'log', t: 'analyst  checks src in three tools, asks the user, checks the device' });
        lines.push({ k: 'res', t: 'resolved in 26 minutes  ·  correct decision  ·  the other 40 alerts waited' });
        lines.push({ k: 'note', t: { ar: 'القرار صح، بس التنبيه الواحد خد نص ساعة. الأربعين التانيين استنوا.', en: 'The decision was right, but one alert took half an hour. The other forty waited.' } });
        verdict = { ok: false, text: { ar: 'قرار صحيح لكن بطيء، والطابور بيتراكم.', en: 'A correct but slow decision, and the queue grows.' } };
        state = [{ k: 'closed_as', v: 'true positive' }, { k: 'time', v: '26 min' }, { k: 'queue', v: '40 waiting' }];
        metrics = { time: '26m', decision: 'correct', code: 'slow' };
      }
    } else {
      lines.push({ k: 'log', t: 'enrichment auto  src reputation: 12 abuse reports  ·  ASN: bulletproof host  ·  first seen 3 days ago' });
      lines.push({ k: 'log', t: 'enrichment auto  account: no travel history, MFA push accepted, device unknown' });
      lines.push({ k: 'log', t: 'enrichment auto  device: unmanaged, 14 days behind on patches' });
      lines.push({ k: 'log', t: 'enrichment auto  history: 9 failures from the same src 4 min before' });
      lines.push({ k: 'res', t: 'score 0.94  ·  recommendation: true positive, isolate the device' });
      lines.push({ k: 'log', t: 'decision  true positive  ·  reason: foreign bulletproof src + unknown device + prior failures  ·  incident INC-2291' });
      lines.push({ k: 'note', t: { ar: 'كل الحقائق الأربعة كانت في الشاشة قبل ما المحلل يسأل سؤالًا واحدًا.', en: 'All four facts were on screen before the analyst asked a single question.' } });
      verdict = { ok: false, text: { ar: 'قرار في دقيقتين بدليل مكتوب، والحادث اتفتح بالصح.', en: 'A decision in two minutes with written evidence, and the right incident opened.' } };
      state = [
        { k: 'score', v: '0.94' },
        { k: 'closed_as', v: 'true positive' },
        { k: 'reason_recorded', v: 'yes' },
        { k: 'incident', v: 'INC-2291, device isolated' }
      ];
      metrics = { time: '2m', decision: 'true positive', code: 'contained' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 59 — إثراء التنبيه: السياق بيقلّل الضوضاء.
// الفكرة: نفس التنبيه (اتصال بعنوان خارجي) ممكن يكون هجومًا أو تحديثًا مشروعًا.
// الإثراء بيضيف: مين بيملك العنوان، مين الجهاز، إيه التاريخ، وهل ده متوقع.
SEC.define({
  num: 59, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'إثراء التنبيه: السياق بيقلّل الضوضاء', en: 'Alert enrichment: context cuts the noise' },
  subtitle: { ar: 'نفس الحدث، معنيان مختلفان', en: 'The same event, two different meanings' },
  card: {
    ar: 'اتصال خارجي من جهاز في الشبكة. لو الوجهة تحديث معروف من جهاز مُدار، ده طبيعي. ولو الوجهة نطاق عمره يومين من جهاز غير مُدار، ده حادث.',
    en: 'An outbound connection from a host. If the destination is a known update service from a managed device, it is normal. If it is a two-day-old domain from an unmanaged device, it is an incident.'
  },
  fact: {
    ar: 'الإثراء بيضيف حقولًا للتنبيه قبل ما المحلل يشوفه: <b>ملكية العنوان</b> (شركة معروفة ولا مستضيف رخيص)، <b>عمر النطاق</b>، <b>حالة الجهاز</b> (مُدار، محدّث)، و<b>السياق الداخلي</b> (فريق، مشروع، تاريخ). القاعدة نفسها ماتغيّرتش — اللي اتغيّر إن القرار بقى ممكن.',
    en: 'Enrichment adds fields before the analyst sees the alert: <b>address ownership</b> (known company or cheap host), <b>domain age</b>, <b>device posture</b> (managed, patched), and <b>internal context</b> (team, project, history). The rule did not change; what changed is that a decision is now possible.'
  },
  tryThis: {
    ar: 'جرّب التنبيه بدون إثراء وشوف المحلل بيقرر إيه. بعدها فعّل الدفاع: نفس التنبيه بيوصل بستة حقول سياق.',
    en: 'Run the alert without enrichment and see what the analyst decides. Then switch the defence on: the same alert arrives with six context fields.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الضوضاء مش بسبب كثرة التنبيهات، لكن بسبب نقص السياق. <b>إثراء تلقائي</b> بيحوّل التنبيه لقرار في ثواني.',
    en: '<b>Takeaway:</b> noise is not too many alerts; it is too little context. <b>Automatic enrichment</b> turns an alert into a decision in seconds.'
  },
  source: { label: 'MITRE ATT&CK T1071.001 — Web Protocols', url: 'https://attack.mitre.org/techniques/T1071/001/' },
  mitre: 'T1071.001',
  target: {
    name: { ar: 'منصة التنبيهات — حقل السياق', en: 'The alert platform — the context fields' },
    url: 'siem://alerts/enrich',
    stack: { ar: 'تنبيه خام بحقلين', en: 'a raw alert with two fields' },
    holds: { ar: 'قرار المحلل', en: 'the analyst decision' }
  },
  control: {
    name: { ar: 'إثراء تلقائي قبل العرض', en: 'Automatic enrichment before display' },
    layer: { ar: 'طبقة العمليات', en: 'the operations layer' },
    how: {
      ar: 'خط الأنابيب بيضيف ملكية العنوان وعمره وحالة الجهاز وسياق الفريق قبل ما التنبيه يوصل، ولو حقل ناقص بيتعلّم «غير معروف» بدل ما يتخمّن.',
      en: 'The pipeline adds ownership, age, device posture and team context before the alert arrives, and a missing field is marked unknown instead of being guessed.'
    }
  },
  payload: {
    label: { ar: 'مستوى الإثراء', en: 'enrichment level' },
    value: 'بدون إثراء',
    presets: [
      { label: { ar: 'بدون إثراء', en: 'none' }, value: 'بدون إثراء' },
      { label: { ar: 'حقلان فقط', en: 'two fields' }, value: 'حقلان' },
      { label: { ar: 'إثراء كامل', en: 'full' }, value: 'إثراء كامل' }
    ]
  },
  metrics: [
    { key: 'fields', label: { ar: 'حقول', en: 'fields' } },
    { key: 'time', label: { ar: 'زمن القرار', en: 'decision time' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بدون/.test(t), two = /حقلان/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'alert  "outbound connection to external host"  src host-ws14  dst cdn-metrics.example  port 443' });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'fields  src, dst   (nothing else)' });
        lines.push({ k: 'res', t: 'analyst  opens three external tools, cannot tell if this is a CDN or a beacon' });
        lines.push({ k: 'res', t: 'decision time 22 min  ·  closed as "unknown, monitor"  ·  same alert next week' });
        verdict = { ok: true, text: { ar: 'تنبيه بحقلين: قرار مؤجّل، والتنبيه هيرجع.', en: 'A two-field alert: a deferred decision, and the alert returns.' } };
        state = [{ k: 'fields', v: '2' }, { k: 'owner_known', v: 'no' }, { k: 'device_posture', v: 'unknown' }];
        metrics = { fields: '2', time: '22m', code: 'deferred' };
      } else {
        lines.push({ k: 'log', t: 'fields  src, dst, bytes, geo  (4 fields)' });
        lines.push({ k: 'res', t: 'analyst  sees a foreign CDN and 40 MB transferred  ·  still cannot judge intent' });
        lines.push({ k: 'res', t: 'decision time 9 min  ·  closed as benign by assumption' });
        lines.push({ k: 'note', t: { ar: 'الحقول زادت لكن السؤال الأساسي لسه: الجهاز ده مُدار؟ والوجهة معروفة؟', en: 'More fields, but the core questions remain: is the device managed, and is the destination known?' } });
        verdict = { ok: true, text: { ar: 'إثراء نصفي: القرار بقى أسرع لكن مش أدق.', en: 'Half enrichment: faster decisions, not better ones.' } };
        state = [{ k: 'fields', v: '4' }, { k: 'owner_known', v: 'no' }, { k: 'device_posture', v: 'unknown' }];
        metrics = { fields: '4', time: '9m', code: 'guess' };
      }
    } else {
      lines.push({ k: 'log', t: 'enrich  dst owner: known CDN, registered 2014  ·  category: analytics  ·  reputation: clean' });
      lines.push({ k: 'log', t: 'enrich  device: managed, patched 6 days ago, owner: finance team, user m.salem' });
      lines.push({ k: 'log', t: 'enrich  history: this dst seen 1,240 times in 30 days from 40 hosts' });
      lines.push({ k: 'res', t: 'verdict  benign, high confidence  ·  auto-closed with the evidence attached' });
      lines.push({ k: 'note', t: { ar: 'نفس الحدث بالظبط. اللي اتغيّر إن المحلل عرف الإجابة قبل ما يسأل.', en: 'Exactly the same event. What changed is that the analyst knew the answer before asking.' } });
      verdict = { ok: false, text: { ar: 'إثراء كامل: إغلاق صحيح في ثوانٍ بدليل.', en: 'Full enrichment: a correct closure in seconds, with evidence.' } };
      state = [
        { k: 'owner', v: 'known CDN, since 2014' },
        { k: 'device', v: 'managed, patched' },
        { k: 'history', v: '1,240 prior connections' },
        { k: 'decision', v: 'benign (auto, evidence attached)' }
      ];
      metrics = { fields: '6', time: '4s', code: 'auto-closed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

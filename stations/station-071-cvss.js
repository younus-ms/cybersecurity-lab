// المحطة 71 — تقييم CVSS: الرقم مش القرار.
// الفكرة: درجة 9.8 مش معناها «سيب كل حاجة». المحطة بتوريك إزاي الدرجة الأساسية
// بتتحسب، وإزاي السياق (بيانات، تعرّض، ضابط موجود) بيغيّر الأولوية الحقيقية.
SEC.define({
  num: 71, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'تقييم CVSS: الرقم مش القرار', en: 'CVSS scoring: the number is not the decision' },
  subtitle: { ar: '9.8 على نظام معزول مش زي 7.5 على الإنترنت', en: 'A 9.8 on an isolated system is not a 7.5 on the internet' },
  card: {
    ar: 'CVSS بيقيس شدة الثغرة نفسها، مش خطورتها عليك. الثغرة نفسها بتاخد نفس الدرجة في أي شركة، لكن الأولوية بتختلف حسب: هل النظام مكشوف؟ فيه بيانات حساسة؟ فيه ضابط بيقلل الأثر؟',
    en: 'CVSS measures the severity of the vulnerability itself, not its danger to you. The same flaw scores the same everywhere, but priority differs by exposure, data sensitivity and the controls already in place.'
  },
  fact: {
    ar: 'المجموعة الأساسية في CVSS v3.1 فيها: <b>الوصول</b> (شبكة/محلي)، <b>التعقيد</b>، <b>الصلاحيات المطلوبة</b>، <b>تفاعل المستخدم</b>، و<b>الأثر</b> على السرية والسلامة والتوافر. الدرجة من 0 إلى 10، والتصنيف: منخفض حتى 3.9، متوسط 4–6.9، عالي 7–8.9، حرج 9–10. والقرار بيضيف طبقة <b>السياق البيئي</b>.',
    en: 'The CVSS v3.1 base set covers <b>attack vector</b> (network/local), <b>complexity</b>, <b>privileges required</b>, <b>user interaction</b>, and <b>impact</b> on confidentiality, integrity and availability. Scores run 0 to 10: low up to 3.9, medium 4 to 6.9, high 7 to 8.9, critical 9 to 10. The decision adds an <b>environmental</b> layer.'
  },
  tryThis: {
    ar: 'اختر الثلاث حالات وشوف الأولوية بتتغيّر إزاي بنفس الدرجة. بعدها فعّل الدفاع: ترتيب بالأثر الفعلي مع درجة أساسية مسجّلة.',
    en: 'Try the three cases and watch priority change at the same score. Then switch the defence on: ordering by real impact with the base score recorded.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> CVSS بيقول «إيه قد الثغرة»، وأنت بتقول «إيه قدها عندي». <b>درجة أساسية + سياق بيئي</b> هو الترتيب الصحيح.',
    en: '<b>Takeaway:</b> CVSS says how big the flaw is; you say how big it is for you. <b>A base score plus environmental context</b> is the right order.'
  },
  source: { label: 'FIRST — CVSS v3.1 Specification', url: 'https://www.first.org/cvss/v3-1/specification-document' },
  mitre: 'T1190',
  target: {
    name: { ar: 'سجل الثغرات — ثغرة واحدة', en: 'The vulnerability register — one entry' },
    url: 'gov://vulns/CVE-2026-0001',
    stack: { ar: 'CVSS أساسي 9.8', en: 'base CVSS 9.8' },
    holds: { ar: 'أولوية الترقيع', en: 'the patching priority' }
  },
  control: {
    name: { ar: 'ترتيب بالأثر الفعلي لا بالرقم', en: 'Order by real impact, not by the number' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'لكل ثغرة: درجة أساسية مسجّلة، ثم سياق بيئي (مكشوف للإنترنت؟ بيانات شخصية؟ ضابط موجود؟)، ثم أولوية بمهلة محددة (24 ساعة، 7 أيام، 30 يومًا) ومالك للتنفيذ.',
      en: 'For each entry: the recorded base score, then environmental context (internet-facing, personal data, existing control), then a priority with a deadline (24 hours, 7 days, 30 days) and an owner.'
    }
  },
  payload: {
    label: { ar: 'حالة النظام', en: 'the system context' },
    value: 'مكشوف على الإنترنت، بلا ضابط',
    presets: [
      { label: { ar: 'مكشوف على الإنترنت', en: 'internet-facing' }, value: 'مكشوف على الإنترنت، بلا ضابط' },
      { label: { ar: 'داخلي بلا بيانات حساسة', en: 'internal, no sensitive data' }, value: 'داخلي بلا بيانات حساسة' },
      { label: { ar: 'معزول خلف ضابط', en: 'isolated behind a control' }, value: 'معزول خلف ضابط' }
    ]
  },
  metrics: [
    { key: 'base', label: { ar: 'الدرجة الأساسية', en: 'base' } },
    { key: 'priority', label: { ar: 'الأولوية', en: 'priority' } },
    { key: 'code', label: { ar: 'المهلة', en: 'deadline' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var exposed = /مكشوف/.test(t), internal = /داخلي/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'vuln  CVE-2026-0001  ·  CVSS:3.1 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H  ·  base 9.8' });

    if (!p.defended) {
      if (exposed) {
        lines.push({ k: 'log', t: 'context  internet-facing, no WAF, no authentication in front' });
        lines.push({ k: 'res', t: 'sorted by base score only  ·  41 other criticals above it in the queue' });
        lines.push({ k: 'log', t: 'patch scheduled with the monthly window  ·  21 days away' });
        lines.push({ k: 'note', t: { ar: 'الترتيب بالرقم حط الثغرة الأهم في الطابور ورا 41 ثغرة أقل منها خطورة عندك.', en: 'Sorting by the number pushed your most dangerous flaw behind 41 that matter less to you.' } });
        verdict = { ok: true, text: { ar: 'ثغرة حرجة على نظام مكشوف بتستنى 21 يومًا.', en: 'A critical flaw on an exposed system waits 21 days.' } };
        state = [{ k: 'base', v: '9.8' }, { k: 'environmental', v: 'not assessed' }, { k: 'queue_position', v: '42' }, { k: 'deadline', v: 'monthly window' }];
        metrics = { base: '9.8', priority: 'queue 42', code: '21 days' };
      } else if (internal) {
        lines.push({ k: 'log', t: 'context  internal only, no personal data, no lateral path' });
        lines.push({ k: 'res', t: 'still treated as critical because the score says so  ·  team spends a week on it' });
        verdict = { ok: true, text: { ar: 'جهد أسبوع على ثغرة أثرها عندك محدود.', en: 'A week of effort on a flaw with limited impact for you.' } };
        state = [{ k: 'base', v: '9.8' }, { k: 'environmental', v: 'not assessed' }, { k: 'effort', v: '5 days' }];
        metrics = { base: '9.8', priority: 'wrongly high', code: '5 days' };
      } else {
        lines.push({ k: 'log', t: 'context  isolated segment, compensating control at the boundary' });
        lines.push({ k: 'res', t: 'score unchanged  ·  team patches it first anyway' });
        verdict = { ok: false, text: { ar: 'الضابط موجود، لكن القرار مبنى على الرقم فقط.', en: 'The control exists, but the decision is based on the number alone.' } };
        state = [{ k: 'base', v: '9.8' }, { k: 'environmental', v: 'not assessed' }, { k: 'control', v: 'present, ignored' }];
        metrics = { base: '9.8', priority: 'unjustified', code: 'first' };
      }
    } else {
      lines.push({ k: 'log', t: 'environmental  modified: AV:N, CR:H, IR:H, AR:H  ·  exposure: internet  ·  data: customer records' });
      lines.push({ k: 'log', t: 'compensating control  none in front of the endpoint  ·  exploit public: yes' });
      lines.push({ k: 'res', t: 'environmental score 10.0  ·  priority P1  ·  deadline 24 hours  ·  owner: platform team' });
      lines.push({ k: 'log', t: 'register  base 9.8 recorded, environmental 10.0 recorded, both kept for the audit trail' });
      lines.push({ k: 'siem   patch ticket opened with the deadline, escalated if not closed in 24h' });
      verdict = { ok: false, text: { ar: 'القرار اتاخد بالأثر الفعلي: 24 ساعة ومالك معروف.', en: 'The decision used real impact: 24 hours and a named owner.' } };
      state = [
        { k: 'base', v: '9.8 (recorded)' },
        { k: 'environmental', v: '10.0' },
        { k: 'priority', v: 'P1, 24h' },
        { k: 'owner', v: 'platform team' }
      ];
      metrics = { base: '9.8', priority: 'P1', code: '24h' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

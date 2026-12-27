// المحطة 72 — إدارة الترقيع: الثغرة اللي بتتصلّح آخر واحدة.
// الفكرة: الترقيع مش «حدّث كل حاجة»، هو ترتيب بمخاطر ومهل. المحطة بتوريك
// إزاي نظام قديم واحد بيفضل مكشوف لسنين لأنه مش في قائمة الأولويات.
SEC.define({
  num: 72, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'إدارة الترقيع: مين بيستنى ومين بيتصلّح', en: 'Patch management: who waits and who gets patched' },
  subtitle: { ar: 'مهلة لكل تصنيف، ومالك لكل نظام', en: 'A deadline per class, an owner per system' },
  card: {
    ar: 'الترقيع الفعّال مش أسرع ترقيع، هو ترتيب: ثغرة حرجة على نظام مكشوف بتتصلّح في 24 ساعة، وثغرة متوسطة على نظام داخلي في 30 يومًا. النظام اللي ملوش مالك هو اللي بيفضل مكشوف.',
    en: 'Effective patching is not the fastest patching, it is ordering: a critical flaw on an exposed system within 24 hours, a medium one on an internal system within 30 days. The system with no owner is the one that stays exposed.'
  },
  fact: {
    ar: 'الترقيع محتاج أربع حاجات: <b>جرد</b> (تعرف عندك إيه)، <b>مالك</b> لكل نظام، <b>مهلة</b> لكل تصنيف خطورة، و<b>استثناء موثّق</b> لما مش ممكن تتصلّح. من غير الأربعة، الترقيع بيبقى رد فعل على أخبار الثغرات، والنظام المنسي بيبقى مدخلًا.',
    en: 'Patching needs four things: an <b>inventory</b> (you know what you have), an <b>owner</b> per system, a <b>deadline</b> per severity class, and a <b>documented exception</b> when a patch is impossible. Without all four, patching becomes reacting to the news, and the forgotten system becomes the way in.'
  },
  tryThis: {
    ar: 'جرّب ترقيعًا بلا جرد وشوف النظام المنسي. بعدها فعّل الدفاع: جرد كامل، مالك، ومهل موثّقة.',
    en: 'Patch without an inventory and watch the forgotten system. Then switch the defence on: full inventory, owners and recorded deadlines.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الثغرة اللي مش في الجرد هي اللي بتتستغل. <b>جرد + مالك + مهلة + استثناء موثّق</b> هو نظام الترقيع.',
    en: '<b>Takeaway:</b> the flaw that is not in the inventory is the one exploited. <b>Inventory + owner + deadline + documented exception</b> is the patching system.'
  },
  source: { label: 'CISA — Binding Operational Directive 19-02 / patch timelines', url: 'https://www.cisa.gov/news-events/directives/bod-19-02-mitigate-vulnerabilities' },
  mitre: 'T1190',
  target: {
    name: { ar: 'أصول الشركة — الجرد', en: 'The company estate — the inventory' },
    url: 'gov://assets',
    stack: { ar: 'جرد يدوي قديم بـ40% من الأجهزة', en: 'a stale manual inventory covering 40% of hosts' },
    holds: { ar: 'أي نظام بيتصلّح وأي بيتنسى', en: 'which system gets patched and which is forgotten' }
  },
  control: {
    name: { ar: 'جرد آلي ومالك ومهل موثّقة', en: 'Automated inventory, owners and recorded deadlines' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'جرد آلي بيكتشف كل جهاز، وكل نظام له مالك مسجّل، ومهل محددة لكل تصنيف (حرج 24 ساعة، عالي 7 أيام، متوسط 30، منخفض 90)، واستثناء مكتوب له تاريخ انتهاء وضابط تعويضي.',
      en: 'Automated discovery covers every host, each system has a registered owner, deadlines are fixed per class (critical 24 hours, high 7 days, medium 30, low 90), and each exception carries an expiry date and a compensating control.'
    }
  },
  payload: {
    label: { ar: 'حالة الجرد', en: 'inventory state' },
    value: 'جرد يدوي قديم',
    presets: [
      { label: { ar: 'جرد يدوي قديم', en: 'stale manual inventory' }, value: 'جرد يدوي قديم' },
      { label: { ar: 'جرد آلي بلا مالكين', en: 'auto inventory, no owners' }, value: 'جرد آلي بلا مالكين' },
      { label: { ar: 'جرد آلي بمهل', en: 'auto inventory with deadlines' }, value: 'جرد آلي بمهل' }
    ]
  },
  metrics: [
    { key: 'known', label: { ar: 'أجهزة معروفة', en: 'hosts known' } },
    { key: 'unpatched', label: { ar: 'مكشوف', en: 'exposed' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var manual = /يدوي/.test(t), noowner = /بلا مالكين/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'patch cycle  November  ·  inventory: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (manual) {
        lines.push({ k: 'log', t: 'inventory  412 hosts listed  ·  automated discovery finds 703' });
        lines.push({ k: 'res', t: '291 hosts never patched  ·  one of them runs an unpatched web server from 2019' });
        lines.push({ k: 'log', t: 'the host has no owner in the register  ·  nobody received the patch ticket' });
        lines.push({ k: 'note', t: { ar: 'الجرد اليدوي نسي 291 جهازًا. النظام المنسي ده هو المدخل المعتاد.', en: 'The manual inventory missed 291 hosts. That forgotten system is the usual way in.' } });
        verdict = { ok: true, text: { ar: '291 جهازًا بلا ترقيع ولا مالك.', en: '291 hosts with no patches and no owner.' } };
        state = [{ k: 'listed', v: '412' }, { k: 'discovered', v: '703' }, { k: 'unowned', v: '291' }, { k: 'unpatched_since', v: '2019' }];
        metrics = { known: '412 of 703', unpatched: '291', code: 'blind spot' };
      } else {
        lines.push({ k: 'log', t: 'inventory  auto, 703 hosts  ·  patch tickets sent to system owners' });
        lines.push({ k: 'res', t: '61 tickets bounced: no owner registered for those systems' });
        verdict = { ok: true, text: { ar: 'الجرد شايف كل حاجة، ومفيش مين مسؤول.', en: 'The inventory sees everything and nobody is accountable.' } };
        state = [{ k: 'listed', v: '703' }, { k: 'no_owner', v: '61 systems' }, { k: 'deadlines', v: 'undefined' }];
        metrics = { known: '703', unpatched: '61', code: 'orphaned' };
      }
    } else {
      lines.push({ k: 'log', t: 'inventory  auto discovery 703/703  ·  owner field required, ticket blocked without one' });
      lines.push({ k: 'log', t: 'classes  critical 24h  ·  high 7d  ·  medium 30d  ·  low 90d  ·  measured from publication' });
      lines.push({ k: 'log', t: 'cycle result  698 patched on time  ·  5 exceptions, each with an expiry date and a compensating control' });
      lines.push({ k: 'res', t: 'exposure window  critical: median 9 hours  ·  high: median 4 days' });
      lines.push({ k: 'siem   overdue patch → ticket to the system owner, then to their manager at +2 days' });
      verdict = { ok: false, text: { ar: 'كل جهاز معروف وله مالك، والمهل مقيسة، والاستثناءات موثّقة.', en: 'Every host is known and owned, deadlines are measured, and exceptions are documented.' } };
      state = [
        { k: 'inventory', v: '703/703 discovered' },
        { k: 'owners', v: 'all assigned' },
        { k: 'on_time', v: '698 of 703' },
        { k: 'exceptions', v: '5, dated + compensating control' }
      ];
      metrics = { known: '703', unpatched: '5 (documented)', code: 'managed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

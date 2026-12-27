// المحطة 77 — PCI DSS: تقليل النطاق أرخص من تأمين كل حاجة.
// الفكرة: النطاق هو اللي بيحدد التكلفة. المحطة بتوريك إزاي شركة بتقلل النطاق
// بتوكنة (tokenization) وبروكسي دفع، فتنزل من 300 نظام إلى 6.
SEC.define({
  num: 77, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'PCI DSS: تقليل النطاق قبل أي ضابط', en: 'PCI DSS: shrink the scope before adding controls' },
  subtitle: { ar: 'من 300 نظام إلى 6', en: 'From 300 systems to 6' },
  card: {
    ar: 'كل نظام بيلمس رقم البطاقة بيدخل النطاق، وبيكلّفك ضوابط وتدقيق. التوكنة والبروكسي بيشيلوا البطاقة من عندك أصلًا، فالنطاق بيصغر والتكلفة بتنزل.',
    en: 'Every system that touches a card number enters scope and costs you controls and audit. Tokenisation and a payment proxy take the card away from you entirely, so scope shrinks and cost falls.'
  },
  fact: {
    ar: 'قاعدة النطاق: <b>لو النظام بيخزّن أو بيمرر أو بيوصل لبيانات حامل البطاقة، فهو داخل النطاق</b>. تقليل النطاق بيتم بثلاث طرق: <b>توكنة</b> (البطاقة بتتحوّل رمزًا)، <b>إعادة توجيه</b> (الدفع بيتم عند مزود)، و<b>عزل شبكي</b> (بيانات البطاقة في شريحة معزولة). كل تقليل بيقلل عدد الأنظمة اللي بتتدقق.',
    en: 'Scope rule: <b>if a system stores, processes or transmits cardholder data, it is in scope</b>. Scope shrinks three ways: <b>tokenisation</b> (the card becomes a token), <b>redirection</b> (payment happens at the provider), and <b>network segmentation</b> (card data in an isolated segment). Each reduction lowers the number of systems audited.'
  },
  tryThis: {
    ar: 'جرّب الحالات الثلاث وشوف عدد الأنظمة في النطاق. بعدها فعّل الدفاع: توكنة وبروكسي وعزل، ونطاق صغير موثّق.',
    en: 'Try the three states and watch the in-scope system count. Then switch the defence on: tokenisation, a proxy, segmentation and a small documented scope.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> أرخص ضابط هو إنك متلمسش البطاقة أصلًا. <b>توكنة + بروكسي + عزل</b> بيصغّروا النطاق قبل ما تضيف أي ضابط.',
    en: '<b>Takeaway:</b> the cheapest control is never touching the card. <b>Tokenisation + a proxy + segmentation</b> shrink scope before you add any control.'
  },
  source: { label: 'PCI Security Standards Council — PCI DSS', url: 'https://www.pcisecuritystandards.org/standards/pci-dss/' },
  mitre: 'T1530',
  target: {
    name: { ar: 'بيئة بيانات حامل البطاقة', en: 'The cardholder data environment' },
    url: 'gov://pci/scope',
    stack: { ar: 'البطاقة بتعدي على 300 نظام', en: 'the card passes through 300 systems' },
    holds: { ar: 'تكلفة التدقيق ومساحة الخطر', en: 'audit cost and risk surface' }
  },
  control: {
    name: { ar: 'توكنة وبروكسي وعزل شبكي', en: 'Tokenisation, a payment proxy and segmentation' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'الدفع بيتم عند مزود (إعادة توجيه)، والباقي عندك بيشوف توكنًا فقط، والشريحة اللي فيها أي بيانات بطاقة معزولة بجدار وقواعد صريحة، والنطاق موثّق ومُراجَع كل ربع.',
      en: 'Payment happens at the provider (redirection), your systems only ever see a token, any remaining card data sits in a segmented zone with a firewall and explicit rules, and the scope is documented and reviewed quarterly.'
    }
  },
  payload: {
    label: { ar: 'حالة النطاق', en: 'scope state' },
    value: 'البطاقة تعدي على كل الأنظمة',
    presets: [
      { label: { ar: 'البطاقة في كل الأنظمة', en: 'card everywhere' }, value: 'البطاقة تعدي على كل الأنظمة' },
      { label: { ar: 'عزل شبكي فقط', en: 'segmentation only' }, value: 'عزل شبكي فقط' },
      { label: { ar: 'توكنة وبروكسي', en: 'tokenisation + proxy' }, value: 'توكنة وبروكسي' }
    ]
  },
  metrics: [
    { key: 'scope', label: { ar: 'أنظمة في النطاق', en: 'in scope' } },
    { key: 'card', label: { ar: 'البطاقة عندك؟', en: 'card held?' } },
    { key: 'code', label: { ar: 'التكلفة', en: 'cost' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var everywhere = /كل الأنظمة/.test(t), seg = /عزل شبكي/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'pci scope  ·  assessment: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (everywhere) {
        lines.push({ k: 'log', t: 'card data  stored in the order DB, passed to billing, logged in the app, copied to analytics' });
        lines.push({ k: 'res', t: 'in scope  300 systems  ·  4 databases with PAN  ·  audit 9 weeks' });
        lines.push({ k: 'log', t: 'finding  PAN found in an application log  ·  the log platform is now in scope too' });
        lines.push({ k: 'note', t: { ar: 'كل نظام لمست البطاقة بيدخل النطاق. وكل نظام جديد بيوسّع التدقيق.', en: 'Every system that touched the card is in scope, and every new system widens the audit.' } });
        verdict = { ok: true, text: { ar: '300 نظام في النطاق، وتدقيق تسعة أسابيع.', en: '300 systems in scope and a nine-week audit.' } };
        state = [{ k: 'in_scope', v: '300' }, { k: 'pan_stores', v: '4' }, { k: 'audit', v: '9 weeks' }];
        metrics = { scope: '300', card: 'yes, everywhere', code: 'expensive' };
      } else {
        lines.push({ k: 'log', t: 'segmentation  card zone isolated behind a firewall  ·  42 systems inside' });
        lines.push({ k: 'res', t: 'in scope  42 systems  ·  audit 3 weeks  ·  but the card is still stored' });
        verdict = { ok: true, text: { ar: 'العزل قلّل النطاق، لكن البطاقة لسه عندك.', en: 'Segmentation cut the scope, but you still hold the card.' } };
        state = [{ k: 'in_scope', v: '42' }, { k: 'pan_stores', v: '1' }, { k: 'audit', v: '3 weeks' }];
        metrics = { scope: '42', card: 'yes, in one zone', code: 'better' };
      }
    } else {
      lines.push({ k: 'log', t: 'redirection  payment page hosted by the provider  ·  card never reaches your servers' });
      lines.push({ k: 'log', t: 'tokenisation  your systems store a token, never a PAN' });
      lines.push({ k: 'log', t: 'segmentation  the token vault is in its own zone, 6 systems, firewall rules explicit' });
      lines.push({ k: 'res', t: 'in scope  6 systems  ·  PAN stores 0  ·  audit 1 week  ·  scope documented' });
      lines.push({ k: 'siem   any PAN-shaped string outside the vault → alert (leak detection)' });
      verdict = { ok: false, text: { ar: 'البطاقة مش عندك أصلًا: ستة أنظمة وتدقيق أسبوع.', en: 'You never hold the card: six systems and a one-week audit.' } };
      state = [
        { k: 'in_scope', v: '6' },
        { k: 'pan_stores', v: '0' },
        { k: 'card_flow', v: 'provider-hosted, tokenised' },
        { k: 'audit', v: '1 week' }
      ];
      metrics = { scope: '6', card: 'no', code: 'cheap' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

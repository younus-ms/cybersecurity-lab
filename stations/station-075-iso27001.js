// المحطة 75 — ISO 27001: الضوابط اللي بتنطبق عليك.
// الفكرة: الشهادة مش «طبقنا 93 ضابطًا»، هي «اخترنا اللي ينطبق وليه، وسجّلنا الباقي».
// المحطة بتوريك بيان التطبيق (SoA) وإزاي اختيار بلا مبرر بيسقط في التدقيق.
SEC.define({
  num: 75, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'ISO 27001: الضوابط اللي بتنطبق عليك', en: 'ISO 27001: the controls that actually apply' },
  subtitle: { ar: 'بيان التطبيق ومبرر كل قرار', en: 'The statement of applicability, with reasons' },
  card: {
    ar: 'الملحق A فيه ضوابط كتير، ومش كلها بتنطبق على كل شركة. المطلوب: بيان تطبيق بيقول لكل ضابط: مطبّق، ولا مستبعد — وليه. الاختيار بلا مبرر هو أشهر سبب لسقوط الشهادة.',
    en: 'Annex A holds many controls and not all apply to every company. What is required is a statement of applicability saying, for each control, applied or excluded, and why. An unjustified exclusion is the most common reason a certificate fails.'
  },
  fact: {
    ar: 'الدورة: <b>تحديد النطاق</b> (إيه اللي داخل الشهادة)، <b>تقييم مخاطر</b>، <b>اختيار ضوابط</b> بمبرر، <b>بيان تطبيق</b>، ثم <b>تدقيق داخلي وخارجي</b>. الضابط المستبعد لازم يكون له سبب مكتوب (مش منطبق على نشاطنا، أو الخطر مقبول بمرجع لتقييم المخاطر).',
    en: 'The cycle: <b>define scope</b> (what the certificate covers), <b>risk assessment</b>, <b>select controls</b> with justification, a <b>statement of applicability</b>, then <b>internal and external audit</b>. Every excluded control needs a written reason (not applicable to our activity, or the risk accepted with a reference to the assessment).'
  },
  tryThis: {
    ar: 'جرّب استبعاد ضوابط بلا مبرر وشوف نتيجة التدقيق. بعدها فعّل الدفاع: بيان تطبيق بمبرر ومرجع لكل بند.',
    en: 'Exclude controls without justification and see the audit result. Then switch the defence on: a statement with a reason and a reference for every entry.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الشهادة مش عدد الضوابط، هي <b>قرار مبرَّر</b>. كل ضابط: مطبّق أو مستبعد، بمبرر، ومرجع لتقييم المخاطر.',
    en: '<b>Takeaway:</b> the certificate is not a control count, it is <b>a justified decision</b>. Every control is applied or excluded, with a reason and a reference to the risk assessment.'
  },
  source: { label: 'ISO/IEC 27001 — Information security management systems', url: 'https://www.iso.org/standard/27001' },
  mitre: 'T1562',
  target: {
    name: { ar: 'نظام إدارة أمن المعلومات', en: 'The information security management system' },
    url: 'gov://isms/soa',
    stack: { ar: '93 ضابطًا في الملحق A', en: '93 controls in Annex A' },
    holds: { ar: 'صلاحية الشهادة', en: 'the validity of the certificate' }
  },
  control: {
    name: { ar: 'بيان تطبيق بمبرر لكل بند', en: 'A statement of applicability justified per entry' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'لكل ضابط: حالة (مطبّق/مستبعد)، مبرر مكتوب، مرجع لنتيجة تقييم المخاطر، ومالك. والمراجعة السنوية بتعيد النظر في كل استبعاد قبل التدقيق.',
      en: 'For each control: status (applied or excluded), a written justification, a reference to the risk assessment result, and an owner. The annual review revisits every exclusion before the audit.'
    }
  },
  payload: {
    label: { ar: 'حالة بيان التطبيق', en: 'statement state' },
    value: 'استبعاد بلا مبرر',
    presets: [
      { label: { ar: 'استبعاد بلا مبرر', en: 'exclusions, no reason' }, value: 'استبعاد بلا مبرر' },
      { label: { ar: 'مبرر عام', en: 'generic reason' }, value: 'مبرر عام' },
      { label: { ar: 'مبرر بمرجع', en: 'justified with references' }, value: 'مبرر بمرجع' }
    ]
  },
  metrics: [
    { key: 'applied', label: { ar: 'مطبّق', en: 'applied' } },
    { key: 'justified', label: { ar: 'مبرَّر', en: 'justified' } },
    { key: 'code', label: { ar: 'التدقيق', en: 'audit' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا مبرر/.test(t), generic = /مبرر عام/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'soa  Annex A 93 controls  ·  scope: SaaS platform + support  ·  state: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'excluded  31 controls  ·  reason field empty for 26 of them' });
        lines.push({ k: 'res', t: 'auditor sample: A.7.4 (physical perimeters), A.8.11 (data masking)' });
        lines.push({ k: 'log', t: 'finding  major nonconformity: exclusion without justification or risk reference' });
        lines.push({ k: 'note', t: { ar: 'الاستبعاد بلا مبرر مش خطأ شكلي: معناها إنك مش عارف بتستبعد إيه.', en: 'An unjustified exclusion is not a formality: it means you do not know what you are excluding.' } });
        verdict = { ok: true, text: { ar: '26 استبعادًا بلا مبرر: عدم مطابقة كبير.', en: '26 unjustified exclusions: a major nonconformity.' } };
        state = [{ k: 'excluded', v: '31' }, { k: 'no_reason', v: '26' }, { k: 'finding', v: 'major nonconformity' }];
        metrics = { applied: '62', justified: '5', code: 'failed' };
      } else {
        lines.push({ k: 'log', t: 'reason field filled for all 31: "not applicable to our business"' });
        lines.push({ k: 'res', t: 'auditor asks for evidence  ·  A.8.11 masking is applicable to a SaaS with customer PII' });
        lines.push({ k: 'log', t: 'finding  minor nonconformity: generic justification not supported by the risk assessment' });
        verdict = { ok: true, text: { ar: 'مبرر عام: مقبول شكليًا ومرفوض موضوعيًا.', en: 'A generic reason: formally present, substantively rejected.' } };
        state = [{ k: 'excluded', v: '31' }, { k: 'generic_reason', v: '31' }, { k: 'finding', v: 'minor nonconformity' }];
        metrics = { applied: '62', justified: '0', code: 'weak' };
      }
    } else {
      lines.push({ k: 'log', t: 'soa  applied 71  ·  excluded 22, each with a reason and a risk-assessment reference' });
      lines.push({ k: 'log', t: 'example  A.7.4 physical perimeters excluded: no owned premises, risk RA-14 accepted with a lease clause' });
      lines.push({ k: 'log', t: 'example  A.8.11 masking applied: customer PII in the support console, control verified by a sample test' });
      lines.push({ k: 'res', t: 'internal audit 12 findings, all closed before the external stage  ·  external: 0 nonconformities' });
      lines.push({ k: 'log', t: 'review  every exclusion revisited annually and signed by the CISO' });
      verdict = { ok: false, text: { ar: 'كل قرار مبرَّر بمرجع، والتدقيق عدّى بلا ملاحظات.', en: 'Every decision is justified with a reference, and the audit passed clean.' } };
      state = [
        { k: 'applied', v: '71' },
        { k: 'excluded', v: '22, all justified' },
        { k: 'risk_refs', v: 'each exclusion linked' },
        { k: 'audit', v: '0 nonconformities' }
      ];
      metrics = { applied: '71', justified: '93 of 93', code: 'certified' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

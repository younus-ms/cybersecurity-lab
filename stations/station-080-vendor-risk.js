// المحطة 80 — مخاطر الموردين: الباب اللي مش تحت سيطرتك.
// الفكرة: المورد بيوصلك بصلاحية، ولو اتضرب بيدخل عليك. المحطة بتوريك الفرق بين
// استبيان قبل التوقيع واستبيان سنوي بلا دليل، وبين مورد له حد أدنى من الضوابط.
SEC.define({
  num: 80, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'مخاطر الموردين: الباب اللي مش تحت سيطرتك', en: 'Vendor risk: the door you do not control' },
  subtitle: { ar: 'استبيان بدليل ولا استبيان بلا معنى', en: 'A questionnaire with evidence, or one without' },
  card: {
    ar: 'المورد بياخد صلاحية على أنظمتك، فثغرة عنده بتبقى ثغرة عندك. السؤال مش «وعدنا إيه» بل «إيه الدليل، وإيه الحد الأدنى اللي بنقبله».',
    en: 'A vendor gets access to your systems, so their breach becomes yours. The question is not what they promised but what the evidence is, and what minimum you accept.'
  },
  fact: {
    ar: 'دورة مخاطر المورد: <b>تصنيف</b> (بيوصل لبيانات إيه)، <b>فحص قبل التوقيع</b> بدليل (شهادة، تقرير تدقيق، استبيان بمراجع)، <b>بند تعاقدي</b> (إخطار بالاختراق، حق التدقيق)، و<b>مراجعة سنوية</b>. المورد الحرج بلا شهادة ولا حق تدقيق هو خطر مقبول بلا قرار.',
    en: 'The vendor cycle: <b>classification</b> (what data it reaches), <b>pre-contract checks</b> with evidence (certification, audit report, a questionnaire with references), a <b>contract clause</b> (breach notification, right to audit), and an <b>annual review</b>. A critical vendor with no certification and no audit right is an accepted risk nobody decided.'
  },
  tryThis: {
    ar: 'جرّب استبيانًا بلا دليل وشوف المورد الحرج. بعدها فعّل الدفاع: تصنيف، دليل، بند تعاقدي، ومراجعة سنوية.',
    en: 'Run a questionnaire with no evidence and watch the critical vendor. Then switch the defence on: classification, evidence, a contract clause and an annual review.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> وعد المورد مش ضابط. <b>دليل + بند تعاقدي + مراجعة</b> هو ما يمكن الاعتماد عليه.',
    en: '<b>Takeaway:</b> a vendor promise is not a control. <b>Evidence + a contract clause + review</b> is what you can rely on.'
  },
  source: { label: 'NIST SP 800-161 — Cybersecurity Supply Chain Risk Management', url: 'https://csrc.nist.gov/pubs/sp/800/161/r1/final' },
  mitre: 'T1195',
  target: {
    name: { ar: 'سجل الموردين', en: 'The vendor register' },
    url: 'gov://vendors/register',
    stack: { ar: '140 موردًا بلا تصنيف', en: '140 vendors with no classification' },
    holds: { ar: 'بيانات العملاء والوصول للأنظمة', en: 'customer data and system access' }
  },
  control: {
    name: { ar: 'تصنيف ودليل وبند تعاقدي', en: 'Classification, evidence and a contract clause' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'كل مورد بيتصنّف حسب البيانات والوصول، والحرج بيحتاج دليلًا (شهادة أو تقرير تدقيق حديث) وبندًا تعاقديًا بالإخطار والحق في التدقيق، ومراجعة سنوية موثّقة.',
      en: 'Each vendor is classified by data and access; critical ones need evidence (a current certification or audit report) and a contract clause covering notification and the right to audit, with a documented annual review.'
    }
  },
  payload: {
    label: { ar: 'طريقة التقييم', en: 'assessment method' },
    value: 'استبيان بلا دليل',
    presets: [
      { label: { ar: 'استبيان بلا دليل', en: 'questionnaire, no evidence' }, value: 'استبيان بلا دليل' },
      { label: { ar: 'دليل قبل التوقيع', en: 'evidence pre-contract' }, value: 'دليل قبل التوقيع' },
      { label: { ar: 'دليل وبند ومراجعة', en: 'evidence, clause, review' }, value: 'دليل وبند ومراجعة' }
    ]
  },
  metrics: [
    { key: 'critical', label: { ar: 'موردون حرجون', en: 'critical vendors' } },
    { key: 'evidence', label: { ar: 'بدليل', en: 'with evidence' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var noev = /بلا دليل/.test(t), pre = /قبل التوقيع/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'vendor review  140 vendors  ·  method: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (noev) {
        lines.push({ k: 'log', t: 'questionnaire  self-declared  ·  "we take security seriously"  ·  no certificate, no audit report' });
        lines.push({ k: 'res', t: '17 critical vendors (customer data + production access) approved on self-declaration' });
        lines.push({ k: 'log', t: 'contract  no breach notification clause  ·  no right to audit' });
        lines.push({ k: 'note', t: { ar: 'سبعتاشر موردًا حرجًا دخلوا على وعد مكتوب من نفسهم. ده مش تقييم، ده تمنّي.', en: 'Seventeen critical vendors came in on their own written promise. That is not an assessment, it is a wish.' } });
        verdict = { ok: true, text: { ar: 'موردون حرجون بلا دليل ولا بند تعاقدي.', en: 'Critical vendors with no evidence and no contract clause.' } };
        state = [{ k: 'critical', v: '17' }, { k: 'with_evidence', v: '0' }, { k: 'breach_clause', v: 'none' }, { k: 'audit_right', v: 'none' }];
        metrics = { critical: '17', evidence: '0', code: 'blind trust' };
      } else {
        lines.push({ k: 'log', t: 'pre-contract  certification requested and received for 17 critical vendors' });
        lines.push({ k: 'res', t: 'no clause and no annual review  ·  the certificate from 2021 is still on file' });
        verdict = { ok: true, text: { ar: 'دليل عند التوقيع بس، وبلا مراجعة بعد كده.', en: 'Evidence at signing only, and no review afterwards.' } };
        state = [{ k: 'critical', v: '17' }, { k: 'with_evidence', v: '17 (2021)' }, { k: 'review', v: 'none' }];
        metrics = { critical: '17', evidence: '17 stale', code: 'frozen' };
      }
    } else {
      lines.push({ k: 'log', t: 'classification  17 critical, 44 important, 79 low  ·  based on data and access' });
      lines.push({ k: 'log', t: 'evidence  17 critical: current SOC 2 or ISO certificate, penetration-test summary, named contact' });
      lines.push({ k: 'log', t: 'contract  72-hour breach notification, right to audit, security annex signed' });
      lines.push({ k: 'res   annual review scheduled  ·  2 vendors failed renewal and were given 90 days or offboarded' });
      lines.push({ k: 'siem   vendor access reviewed quarterly against the register; orphaned accounts revoked' });
      verdict = { ok: false, text: { ar: 'كل مورد حرج له دليل حديث وبند تعاقدي ومراجعة، واللي فشل خرج.', en: 'Every critical vendor has current evidence, a clause and a review, and the ones that failed are out.' } };
      state = [
        { k: 'classified', v: '140 of 140' },
        { k: 'critical_with_evidence', v: '17 of 17, current' },
        { k: 'contract_clauses', v: 'notification + audit right' },
        { k: 'renewals', v: '2 offboarded' }
      ];
      metrics = { critical: '17', evidence: '17 current', code: 'managed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

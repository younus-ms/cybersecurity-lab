// المحطة 53 — خط أنابيب السجلات: التطبيع قبل التحليل.
// الفكرة: كل نظام بيكتب بشكل مختلف. قبل أي قاعدة، السجل لازم يتفكك (parse) ويتوحّد (normalize)
// وإلا القاعدة بتفشل مش لأن الهجوم مش موجود، بل لأن الحقل مش موجود.
SEC.define({
  num: 53, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'خط أنابيب السجلات: التطبيع قبل التحليل', en: 'The log pipeline: normalization before analysis' },
  subtitle: { ar: 'نفس الحدث بصياغتين مختلفتين', en: 'The same event, written two different ways' },
  card: {
    ar: 'سجل لينكس بيكتب <code>Failed password for m.salem from 203.0.113.44</code>، وسجل ويندوز بيكتب <code>EventID 4625, TargetUserName, IpAddress</code>. من غير تطبيع، القاعدة مش هتلاقي الاتنين.',
    en: 'A Linux log writes <code>Failed password for m.salem from 203.0.113.44</code>; a Windows log writes <code>EventID 4625, TargetUserName, IpAddress</code>. Without normalization, one rule cannot find both.'
  },
  fact: {
    ar: 'خط الأنابيب أربع خطوات: <b>جمع</b> (وكيل على الجهاز)، <b>تفكيك</b> (تحويل النص لحقول)، <b>تطبيع</b> (اسم موحّد للحقل + نوعه)، و<b>إثراء</b> (إضافة السياق). لو التفكيك فشل، السجل بيتبعت كـ«غير معروف» — وبيسقط من كل قاعدة بتعتمد على الحقل.',
    en: 'Four stages: <b>collect</b> (an agent on the host), <b>parse</b> (text into fields), <b>normalize</b> (one field name and type), and <b>enrich</b> (add context). If parsing fails the record lands as unparsed, and it drops out of every rule that needs the field.'
  },
  tryThis: {
    ar: 'جرّب السجلات بدون تطبيع وشوف القاعدة بتفوّت إيه. بعدها فعّل الدفاع: التفكيك بيفشل بأمان، والسجل غير المفهوم بيتحفظ وبيتنبّه عليه.',
    en: 'Run the logs without normalization and see what the rule misses. Then switch the defence on: parsing fails safe, and an unparsed record is kept and alerted on.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الهجوم ممكن يكون في السجل وقاعدة الكشف تفوّته. <b>تفكيك مراقَب + تطبيع + تنبيه على السجلات غير المفهومة</b> بيمنع الفشل الصامت.',
    en: '<b>Takeaway:</b> the attack can be in the log and the rule still miss it. <b>Monitored parsing + normalization + an alert on unparsed records</b> prevents silent failure.'
  },
  source: { label: 'MITRE ATT&CK T1562.006 — Impair Defenses: Indicator Blocking', url: 'https://attack.mitre.org/techniques/T1562/006/' },
  mitre: 'T1562.006',
  target: {
    name: { ar: 'خط أنابيب السجلات', en: 'The log pipeline' },
    url: 'pipeline://ingest',
    stack: { ar: 'لينكس + ويندوز + تطبيق ويب', en: 'Linux, Windows and a web app' },
    holds: { ar: 'كل الأحداث اللي القواعد بتعتمد عليها', en: 'every event the rules depend on' }
  },
  control: {
    name: { ar: 'تفكيك مراقَب وتطبيع كامل', en: 'Monitored parsing with full normalization' },
    layer: { ar: 'طبقة السجلات', en: 'the logging layer' },
    how: {
      ar: 'كل مصدر ليه قاعدة تفكيك مختبرة، ونسبة السجلات غير المفكوكة بيتنبّه عليها، وكل حقل ليه اسم موحّد ونوع محدد، والسجل الأصلي بيتحفظ جانب السجل المطبّع.',
      en: 'Each source has a tested parse rule, the unparsed ratio is alerted on, every field has one normalized name and type, and the raw record is kept alongside the normalized one.'
    }
  },
  payload: {
    label: { ar: 'حالة خط الأنابيب', en: 'pipeline state' },
    value: 'بدون تطبيع',
    presets: [
      { label: { ar: 'بدون تطبيع', en: 'no normalization' }, value: 'بدون تطبيع' },
      { label: { ar: 'تطبيع للحقل الأساسي فقط', en: 'key field only' }, value: 'تطبيع جزئي' },
      { label: { ar: 'تطبيع كامل', en: 'full normalization' }, value: 'تطبيع كامل' }
    ]
  },
  metrics: [
    { key: 'parsed', label: { ar: 'مفكوك', en: 'parsed' } },
    { key: 'matched', label: { ar: 'قاعدة لقته', en: 'rule matched' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بدون/.test(t), full = /كامل/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'ingest  3 sources  ·  linux auth, windows 4625, web app login' });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'parse    linux   raw: "Failed password for m.salem from 203.0.113.44 port 51022"' });
        lines.push({ k: 'res', t: 'stored as message text only  ·  no user field, no src_ip field' });
        lines.push({ k: 'log', t: 'parse    windows raw XML kept  ·  TargetUserName not extracted' });
        lines.push({ k: 'res', t: 'rule auth-failure-burst → 0 matches  ·  events are present but invisible to the rule' });
        lines.push({ k: 'note', t: { ar: 'الهجوم موجود في السجل، والقاعدة شغالة، ومفيش تنبيه. ده أخطر نوع فشل: صامت.', en: 'The attack is in the log, the rule is live, and no alert fires. That is the worst kind of failure: silent.' } });
        verdict = { ok: true, text: { ar: 'السجل موجود بس القاعدة مش شايفاه.', en: 'The log is there, but the rule cannot see it.' } };
        state = [{ k: 'raw_kept', v: 'yes' }, { k: 'normalized_fields', v: 'none' }, { k: 'rule_matches', v: '0' }];
        metrics = { parsed: '0%', matched: '0', code: 'silent' };
      } else {
        lines.push({ k: 'log', t: 'parse    linux   user=m.salem src_ip=203.0.113.44 result=fail' });
        lines.push({ k: 'res', t: 'windows 4625 → message text only (TargetUserName not mapped)' });
        lines.push({ k: 'res', t: 'rule auth-failure-burst → 6 matches (linux only)' });
        lines.push({ k: 'note', t: { ar: 'قاعدة واحدة شغالة على مصدر واحد. الهجوم اللي بيلف بين النظامين بيبان نصه.', en: 'One rule works on one source. An attack that moves across both systems is only half visible.' } });
        verdict = { ok: true, text: { ar: 'تطبيع جزئي: نص التغطية مفقود.', en: 'Partial normalization: half the coverage is missing.' } };
        state = [{ k: 'linux_fields', v: 'user, src_ip, result' }, { k: 'windows_fields', v: 'not extracted' }, { k: 'rule_matches', v: '6 (linux only)' }];
        metrics = { parsed: '50%', matched: '6', code: 'partial' };
      }
    } else {
      lines.push({ k: 'log', t: 'parse    linux   → user, src_ip, result, service   (rule v4)' });
      lines.push({ k: 'log', t: 'parse    windows → EventID 4625 mapped: user, src_ip, logon_type, status' });
      lines.push({ k: 'log', t: 'parse    web app → user, src_ip, result, user_agent' });
      lines.push({ k: 'res', t: 'normalized 3 sources → 1 schema  ·  unparsed ratio 0.2%  ·  threshold 2%' });
      lines.push({ k: 'siem     rule auth-failure-burst → 13 matches across all three sources' });
      lines.push({ k: 'log', t: 'alert    unparsed ratio > 2% on any source → ticket to the pipeline owner' });
      verdict = { ok: false, text: { ar: 'التلاتة بقوا شكل واحد، والقاعدة شافت الكل.', en: 'All three sources share one schema, and the rule sees everything.' } };
      state = [
        { k: 'schema', v: 'user, src_ip, result, service, ts' },
        { k: 'unparsed_ratio', v: '0.2% (alert at 2%)' },
        { k: 'rule_matches', v: '13 across 3 sources' },
        { k: 'raw_retained', v: 'yes, for evidence' }
      ];
      metrics = { parsed: '99.8%', matched: '13', code: 'normalized' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

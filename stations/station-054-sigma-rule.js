// المحطة 54 — قاعدة Sigma: كشف قابل للنقل بين المنصات.
// الفكرة: قاعدة مكتوبة لـSplunk مش بتشتغل في Elastic. Sigma لغة محايدة بتتترجم للأتنين.
// المحطة بتوريك القاعدة، والترجمة، والخطأ الشائع اللي بيخلي القاعدة ميتة.
SEC.define({
  num: 54, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'Sigma: قاعدة كشف قابلة للنقل', en: 'Sigma: a detection rule you can carry between platforms' },
  subtitle: { ar: 'قاعدة واحدة، ترجمتان، خطأ شائع', en: 'One rule, two translations, one common mistake' },
  card: {
    ar: 'القاعدة بتتكتب مرة بصيغة Sigma، وبتتترجم لـSplunk وElastic وSentinel. لكن الترجمة الحرفية بتحوّل الحقل الغلط لشرط مستحيل، والقاعدة بتفضل شغالة ومبتلقطش حاجة.',
    en: 'The rule is written once in Sigma and translated to Splunk, Elastic and Sentinel. But a literal translation can turn one wrong field into an impossible condition, and the rule stays live while matching nothing.'
  },
  fact: {
    ar: 'Sigma بتعتمد على <b>حقول منطقية</b> (اسم المستخدم، العملية، سطر الأوامر) مش أسماء حقول المنصة. أداة الترجمة (sigma-cli / pySigma) بتحوّل الحقل لاسمه في كل منصة. لو اسم الحقل مش موجود في مخطط المنصة، الترجمة بتنجح لكن المطابقة بتفشل.',
    en: 'Sigma uses <b>logical fields</b> (user, process, command line), not platform field names. A translator (sigma-cli / pySigma) maps each field to its name on each platform. If the field does not exist in that platform\'s schema, the translation still succeeds while matching nothing.'
  },
  tryThis: {
    ar: 'اختر الترجمة الحرفية وشوف المطابقات صفر. بعدها فعّل الدفاع: القاعدة بتتفحص على بيانات حقيقية قبل النشر، والحقل الغلط بيتمسك.',
    en: 'Choose the literal translation and watch matches fall to zero. Then switch the defence on: the rule is tested against real data before publishing, and the wrong field is caught.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> القاعدة اللي مش بتتلقط حاجة أسوأ من مفيش قاعدة، لأنها بتدّي إحساس بالتغطية. <b>اختبار على بيانات حقيقية</b> شرط النشر.',
    en: '<b>Takeaway:</b> a rule that matches nothing is worse than no rule, because it creates a false sense of coverage. <b>Testing against real data</b> is a publish requirement.'
  },
  source: { label: 'Sigma — Generic Signature Format for SIEM Systems', url: 'https://github.com/SigmaHQ/sigma' },
  mitre: 'T1059.001',
  target: {
    name: { ar: 'منصتان — Splunk وElastic', en: 'Two platforms — Splunk and Elastic' },
    url: 'siem://rules/sigma',
    stack: { ar: 'مخطط حقول مختلف في كل منصة', en: 'a different field schema per platform' },
    holds: { ar: 'قاعدة واحدة لازم تشتغل في الاتنين', en: 'one rule that must work on both' }
  },
  control: {
    name: { ar: 'فحص الترجمة على بيانات حقيقية', en: 'Translation tested against real data' },
    layer: { ar: 'طبقة الكشف', en: 'the detection layer' },
    how: {
      ar: 'خط النشر بيترجم القاعدة، بيشغّلها على عيّنة تاريخية من كل منصة، ويرفض النشر لو المطابقات صفر أو الحقل مش موجود في المخطط.',
      en: 'The publish pipeline translates the rule, runs it against a historical sample from each platform, and refuses to publish when matches are zero or a field is missing from the schema.'
    }
  },
  payload: {
    label: { ar: 'طريقة الترجمة', en: 'translation mode' },
    value: 'حرفية بدون فحص',
    presets: [
      { label: { ar: 'حرفية بدون فحص', en: 'literal, untested' }, value: 'حرفية بدون فحص' },
      { label: { ar: 'مع فحص على عيّنة', en: 'tested on a sample' }, value: 'مع فحص على عيّنة' },
      { label: { ar: 'فحص + مخطط موثّق', en: 'tested + mapped schema' }, value: 'فحص + مخطط موثّق' }
    ]
  },
  metrics: [
    { key: 'splunk', label: { ar: 'Splunk', en: 'Splunk' } },
    { key: 'elastic', label: { ar: 'Elastic', en: 'Elastic' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var literal = /حرفية/.test(t), mapped = /مخطط/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'sigma  title: PowerShell with hidden window  ·  logsource: process_creation  ·  selection: CommandLine contains -w hidden' });

    if (!p.defended) {
      if (literal) {
        lines.push({ k: 'log', t: 'translate  splunk   index=* CommandLine="*-w hidden*"   → published' });
        lines.push({ k: 'log', t: 'translate  elastic  process.command_line : "*-w hidden*"  → published' });
        lines.push({ k: 'res', t: 'matches   splunk 0  ·  elastic 0  ·  both rules live and silent' });
        lines.push({ k: 'log', t: 'cause     the platform field is process.command_line in ECS and CommandLine only after a custom extract' });
        lines.push({ k: 'note', t: { ar: 'القاعدة اتنشرت، والداشبورد أخضر، والتغطية صفر. الحقل كان اسمه مختلف.', en: 'The rule shipped, the dashboard is green, and coverage is zero. The field simply had a different name.' } });
        verdict = { ok: true, text: { ar: 'ترجمة حرفية: قاعدتان شغالتان وصفر مطابقة.', en: 'Literal translation: two live rules, zero matches.' } };
        state = [{ k: 'splunk_matches', v: '0' }, { k: 'elastic_matches', v: '0' }, { k: 'field_exists', v: 'no' }];
        metrics = { splunk: '0', elastic: '0', code: 'dead rule' };
      } else {
        lines.push({ k: 'log', t: 'translate  splunk   index=endpoint CommandLine="*-w hidden*"' });
        lines.push({ k: 'log', t: 'translate  elastic  process.command_line : "*-w hidden*"' });
        lines.push({ k: 'res', t: 'sample test  splunk 7 matches  ·  elastic 0 matches  ·  published anyway' });
        lines.push({ k: 'note', t: { ar: 'الفحص كان على منصة واحدة. التانية اتكشفت بس بعد النشر.', en: 'The test covered one platform only. The other was discovered after publishing.' } });
        verdict = { ok: true, text: { ar: 'فحص ناقص: منصة واحدة اتفحصت.', en: 'Incomplete testing: only one platform was checked.' } };
        state = [{ k: 'splunk_matches', v: '7' }, { k: 'elastic_matches', v: '0' }, { k: 'gate', v: 'partial' }];
        metrics = { splunk: '7', elastic: '0', code: 'half' };
      }
    } else {
      lines.push({ k: 'log', t: 'translate  splunk   index=endpoint CommandLine="*-w hidden*"   → 7 sample matches' });
      lines.push({ k: 'log', t: 'translate  elastic  process.command_line : "*-w hidden*"     → 9 sample matches' });
      lines.push({ k: 'log', t: 'schema map  CommandLine → process.command_line (ECS 8.x)  ·  documented in the rule header' });
      lines.push({ k: 'res', t: 'gate passed  ·  both platforms > 0 matches on the 30-day sample' });
      lines.push({ k: 'siem  rule SIG-0042 published to both  ·  ATT&CK T1059.001  ·  owner: detection engineering' });
      verdict = { ok: false, text: { ar: 'قاعدة واحدة، منصتان، ومطابقات في الاتنين قبل النشر.', en: 'One rule, two platforms, and matches on both before publishing.' } };
      state = [
        { k: 'splunk_matches', v: '7 (sample)' },
        { k: 'elastic_matches', v: '9 (sample)' },
        { k: 'schema_map', v: 'documented in the rule' },
        { k: 'publish_gate', v: 'passed on both' }
      ];
      metrics = { splunk: '7', elastic: '9', code: 'published' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

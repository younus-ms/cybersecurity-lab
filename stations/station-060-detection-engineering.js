// المحطة 60 — هندسة الكشف: سدّ فجوة التغطية.
// الفكرة: بدل ما تسأل «عملت كام قاعدة؟»، اسأل «أي تقنية في الخريطة مفيهاش كشف؟».
// المحطة بتقيس التغطية على ATT&CK وتوريك إزاي الفجوة بتتكشف بالهجوم لا بالعدد.
SEC.define({
  num: 60, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'هندسة الكشف: قياس التغطية بسدّ الفجوات', en: 'Detection engineering: measuring coverage by the gaps' },
  subtitle: { ar: '200 قاعدة ومفيش كشف على تقنية واحدة', en: '200 rules, and one technique with no detection' },
  card: {
    ar: 'عدد القواعد مش مقياس. المقياس هو: أي تقنيات في خريطة ATT&CK اللي بنستخدمها مفيهاش قاعدة تغطيها؟ والفجوة بتظهر لما تجرّب الهجوم، مش لما تعدّ القواعد.',
    en: 'Rule count is not the measure. The measure is: which techniques in our ATT&CK map have no rule that covers them? A gap shows up when you run the attack, not when you count the rules.'
  },
  fact: {
    ar: 'التغطية بتتقاس بثلاث طبقات: <b>هل البيانات موجودة</b> (سجل أو تيليمتري)، <b>هل فيه قاعدة</b> على هذه البيانات، و<b>هل القاعدة بتشتغل فعلًا</b> (اختبار بأساليب المحاكاة). فجوة في أي طبقة = كشف غير موجود، حتى لو العدد كبير.',
    en: 'Coverage has three layers: <b>is the data there</b> (log or telemetry), <b>is there a rule</b> on that data, and <b>does the rule actually fire</b> (tested with adversary emulation). A gap in any layer means no detection, however large the rule count.'
  },
  tryThis: {
    ar: 'جرّب الهجوم على التغطية الحالية وشوف بيتلقط ولا لأ. بعدها فعّل الدفاع: القاعدة الجديدة بتتكتب وتتجرّب على نفس الهجوم.',
    en: 'Run the attack against current coverage and see whether it is caught. Then switch the defence on: the missing rule is written and tested against the same attack.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التغطية بتُقاس بالفجوات المسدودة، لا بعدد القواعد. <b>خريطة + بيانات + قاعدة + اختبار</b> هو المقياس الحقيقي.',
    en: '<b>Takeaway:</b> coverage is measured by gaps closed, not rules written. <b>Map + data + rule + test</b> is the real measure.'
  },
  source: { label: 'MITRE ATT&CK — Detection, testing and coverage', url: 'https://attack.mitre.org/resources/engage-with-attack/benefactors/' },
  mitre: 'T1003.001',
  target: {
    name: { ar: 'برنامج الكشف — 200 قاعدة', en: 'The detection programme — 200 rules' },
    url: 'detect://coverage',
    stack: { ar: 'قواعد كثيرة، تغطية غير مقيسة', en: 'many rules, unmeasured coverage' },
    holds: { ar: 'الثقة إن الهجمات هتتلقط', en: 'the belief that attacks will be caught' }
  },
  control: {
    name: { ar: 'قياس تغطية بثلاث طبقات واختبار بالهجوم', en: 'Three-layer coverage measurement tested by attack' },
    layer: { ar: 'طبقة الكشف', en: 'the detection layer' },
    how: {
      ar: 'لكل تقنية في الخريطة: هل البيانات متجمّعة؟ هل فيه قاعدة؟ هل القاعدة اتجرّبت بمحاكاة؟ والفجوة بتتحوّل لمهمة لها مالك وتاريخ.',
      en: 'For each mapped technique: is the data collected, is there a rule, and has the rule been tested with emulation? Each gap becomes a task with an owner and a date.'
    }
  },
  payload: {
    label: { ar: 'التقنية المختبرة', en: 'technique under test' },
    value: 'T1003.001 — تفريغ LSASS',
    presets: [
      { label: { ar: 'تفريغ LSASS', en: 'LSASS dumping' }, value: 'T1003.001 — تفريغ LSASS' },
      { label: { ar: 'استمرارية Run key', en: 'Run key persistence' }, value: 'T1547.001 — Run key' },
      { label: { ar: 'تنفيذ PowerShell', en: 'PowerShell execution' }, value: 'T1059.001 — PowerShell' }
    ]
  },
  metrics: [
    { key: 'data', label: { ar: 'البيانات', en: 'data' } },
    { key: 'rule', label: { ar: 'قاعدة', en: 'rule' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var lsass = /LSASS|1003/.test(t), runkey = /Run key|1547/.test(t), ps = /PowerShell|1059/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'coverage check  technique ' + SEC.ascii(t) + '  ·  rules in library: 200' });

    if (!p.defended) {
      if (lsass) {
        lines.push({ k: 'log', t: 'data   sysmon EID 10 (process access)  ·  collected: no' });
        lines.push({ k: 'log', t: 'rule   none on lsass access  ·  library has 200 rules, none for T1003.001' });
        lines.push({ k: 'res', t: 'emulation  mimikatz-style access ran undetected  ·  gap confirmed in 2 of 3 layers' });
        lines.push({ k: 'note', t: { ar: 'مئتا قاعدة ومفيش واحدة على أخطر تقنية لسرقة بيانات الاعتماد. العدد كان بيطمّن من غير سبب.', en: 'Two hundred rules and none on the most damaging credential-theft technique. The count was reassuring for no reason.' } });
        verdict = { ok: true, text: { ar: 'فجوة كاملة: مفيش بيانات ولا قاعدة.', en: 'A total gap: no data and no rule.' } };
        state = [{ k: 'data_collected', v: 'no (EID 10 off)' }, { k: 'rule', v: 'none' }, { k: 'emulation', v: 'undetected' }, { k: 'gap_owner', v: 'unassigned' }];
        metrics = { data: '✘', rule: '✘', code: 'blind' };
      } else if (runkey) {
        lines.push({ k: 'log', t: 'data   sysmon EID 13  ·  collected: yes' });
        lines.push({ k: 'log', t: 'rule   one rule exists, but only for HKLM, not HKCU' });
        lines.push({ k: 'res', t: 'emulation  HKCU write succeeded with no alert  ·  partial coverage' });
        verdict = { ok: true, text: { ar: 'بيانات موجودة وقاعدة ناقصة: التغطية نصها.', en: 'Data exists and the rule is incomplete: half coverage.' } };
        state = [{ k: 'data_collected', v: 'yes' }, { k: 'rule', v: 'HKLM only' }, { k: 'emulation', v: 'HKCU undetected' }];
        metrics = { data: '✔', rule: 'partial', code: 'half' };
      } else if (ps) {
        lines.push({ k: 'log', t: 'data   EID 4688 with command line  ·  collected: yes' });
        lines.push({ k: 'log', t: 'rule   6 rules on PowerShell, 4 fire on normal admin scripts' });
        lines.push({ k: 'res', t: 'emulation  hidden-window download caught, but 300 false alerts/day from admin tooling' });
        verdict = { ok: false, text: { ar: 'الكشف موجود لكن الضوضاء عالية: القاعدة محتاجة تضييق.', en: 'Detection exists but noise is high: the rule needs tightening.' } };
        state = [{ k: 'data_collected', v: 'yes' }, { k: 'rules', v: '6' }, { k: 'false_alerts', v: '300/day' }];
        metrics = { data: '✔', rule: '✔ noisy', code: 'tune' };
      } else {
        lines.push({ k: 'res', t: 'no technique selected' });
        verdict = { ok: true, text: { ar: 'اختار تقنية.', en: 'Pick a technique.' } };
        state = [{ k: 'status', v: 'idle' }];
        metrics = { data: '—', rule: '—', code: 'idle' };
      }
    } else {
      lines.push({ k: 'log', t: 'data   EID 10 enabled with a filter for lsass access  ·  collection verified by test event' });
      lines.push({ k: 'log', t: 'rule   DET-0180: process access to lsass from a non-system process  ·  owner: detection engineering' });
      lines.push({ k: 'log', t: 'test   emulation re-run  ·  alert fired in 3s  ·  false positives in 30-day backtest: 2' });
      lines.push({ k: 'siem   coverage board updated: T1003.001 now data ✔ rule ✔ tested ✔' });
      lines.push({ k: 'res   gap closed and recorded, next gap queued by risk, not by rule count' });
      verdict = { ok: false, text: { ar: 'الفجوة اتسدّت واتقاس تأثيرها: تنبيه في 3 ثواني وإيجابيتان كاذبتان.', en: 'The gap is closed and measured: an alert in three seconds and two false positives.' } };
      state = [
        { k: 'data', v: 'EID 10 collected' },
        { k: 'rule', v: 'DET-0180, owned' },
        { k: 'emulation', v: 'fired in 3s' },
        { k: 'false_positives', v: '2 in 30 days' }
      ];
      metrics = { data: '✔', rule: '✔', code: 'covered' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

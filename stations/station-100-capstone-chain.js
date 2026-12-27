// المحطة 100 — المحطة الختامية: السلسلة كاملة، وأين تقطعها.
// الفكرة: المحطات الـ99 كانت كل حلقة على حدة. المحطة دي بتشغّل السلسلة كاملة
// وبتسألك: فين تختار تقطعها؟ والإجابة الصح: في أول حلقة تقدر توصلها.
SEC.define({
  num: 100, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'الختام: السلسلة كاملة، وأين تقطعها', en: 'The capstone: the whole chain, and where you cut it' },
  subtitle: { ar: 'ست حلقات، ونقطة قطع واحدة', en: 'Six links, one point of control' },
  card: {
    ar: 'مرفق → تنفيذ → استمرارية → تصعيد → حركة جانبية → أثر. كل محطة في المختبر كانت حلقة. المحطة دي بتوريك السلسلة كاملة، وإن كل حلقة تقطعها بتوفّر مرحلة من اللي بعدها.',
    en: 'Attachment, execution, persistence, privilege, lateral movement, impact. Every station in this lab was one link. This one shows the whole chain and that every link you cut saves a stage downstream.'
  },
  fact: {
    ar: 'السلسلة بتتقطع بأي ضابط في أي حلقة، لكن <b>التكلفة بتزيد كل ما تتأخر</b>: منع المرفق بيمنع كل حاجة بعده، وقطع الحركة الجانبية بيسيب المهاجم جوّه حساب واحد، والنسخة الاحتياطية بتخفف الأثر بعد ما يحصل. القاعدة: <b>اقطع في أبكر حلقة عندك دليل عليها</b>.',
    en: 'The chain can be cut by a control at any link, but <b>the cost rises the later you cut</b>: blocking the attachment prevents everything after it, cutting lateral movement leaves the attacker in one account, and backups only soften the impact after it happened. The rule: <b>cut at the earliest link you have evidence for</b>.'
  },
  tryThis: {
    ar: 'اختر نقطة القطع وشوف إيه اللي بيوصل. بعدها فعّل الدفاع: ضوابط متراكبة على كل حلقة، مش ضابط واحد.',
    en: 'Pick the cut point and see what still lands. Then switch the defence on: layered controls at every link, not one control.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الأمن مش ضابط واحد، هو <b>طبقات على كل حلقة</b>. لو عايز تراجع المختبر: ابدأ من المحطة اللي ضابطها مش موجود عندك.',
    en: '<b>Takeaway:</b> security is not one control, it is <b>layers on every link</b>. To review the lab: start with the station whose control you do not have.'
  },
  source: { label: 'MITRE ATT&CK — Enterprise tactics overview', url: 'https://attack.mitre.org/tactics/enterprise/' },
  mitre: 'T1566',
  target: {
    name: { ar: 'الشركة — سلسلة كاملة', en: 'The company — one full chain' },
    url: 'chain://end-to-end',
    stack: { ar: 'ضوابط متفرقة وغير متراكبة', en: 'scattered, unlayered controls' },
    holds: { ar: 'كل ما بنيته في المحطات السابقة', en: 'everything built in the earlier stations' }
  },
  control: {
    name: { ar: 'طبقات على كل حلقة', en: 'Layers at every link' },
    layer: { ar: 'كل الطبقات', en: 'every layer' },
    how: {
      ar: 'منع المرفق عند البوابة، تقييد الماكرو، EDR على شجرة العمليات، أقل صلاحية على الحسابات، عزل شبكي، ونسخ احتياطي غير قابل للتغيير — كل حلقة ليها ضابط، وفشل واحد مايسقّطش الباقي.',
      en: 'Attachment blocking at the gateway, macro restriction, EDR on the process tree, least privilege on accounts, network isolation, and immutable backups: every link has a control, and one failure does not collapse the rest.'
    }
  },
  payload: {
    label: { ar: 'نقطة القطع', en: 'cut point' },
    value: 'بلا قطع — السلسلة كاملة',
    presets: [
      { label: { ar: 'بلا قطع', en: 'no cut' }, value: 'بلا قطع — السلسلة كاملة' },
      { label: { ar: 'قطع عند المرفق', en: 'cut at the attachment' }, value: 'قطع عند المرفق' },
      { label: { ar: 'قطع عند الحركة الجانبية', en: 'cut at lateral movement' }, value: 'قطع عند الحركة الجانبية' },
      { label: { ar: 'طبقات على كل حلقة', en: 'layers at every link' }, value: 'طبقات على كل حلقة' }
    ]
  },
  metrics: [
    { key: 'stages', label: { ar: 'حلقات نفّذها', en: 'stages reached' } },
    { key: 'impact', label: { ar: 'الأثر', en: 'impact' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا قطع/.test(t), early = /المرفق/.test(t), lateral = /الجانبية/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'chain  attachment → execution → persistence → privilege → lateral → impact  ·  cut: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: '01  invoice.docm delivered  ·  02  macro spawns powershell  ·  03  Run key written' });
        lines.push({ k: 'log', t: '04  local admin via a stored credential  ·  05  psexec to 3 servers  ·  06  412,000 files encrypted' });
        lines.push({ k: 'res', t: '6 of 6 stages  ·  recovery: restore from a backup that was never tested' });
        verdict = { ok: true, text: { ar: 'السلسلة كاملة: من مرفق واحد لـ412 ألف ملف.', en: 'The full chain: from one attachment to 412,000 files.' } };
        state = [{ k: 'stages', v: '6 of 6' }, { k: 'hosts', v: '3 servers' }, { k: 'files', v: '412,000' }, { k: 'recovery', v: 'untested' }];
        metrics = { stages: '6/6', impact: '412k files', code: 'ransomed' };
      } else if (early) {
        lines.push({ k: 'log', t: '01  attachment blocked at the gateway  ·  no execution, no persistence, no lateral' });
        lines.push({ k: 'res', t: '1 of 6 stages  ·  zero hosts touched' });
        lines.push({ k: 'note', t: { ar: 'ضابط واحد في الحلقة الأولى أوقف خمس حلقات. ده أرخص ضابط في السلسلة.', en: 'One control at the first link stopped five. It is the cheapest control in the chain.' } });
        verdict = { ok: false, text: { ar: 'القطع عند المرفق: صفر أثر.', en: 'Cut at the attachment: zero impact.' } };
        state = [{ k: 'stages', v: '1 of 6 (blocked)' }, { k: 'hosts', v: '0' }, { k: 'impact', v: 'none' }];
        metrics = { stages: '1/6', impact: 'none', code: 'prevented' };
      } else if (lateral) {
        lines.push({ k: 'log', t: '01-04  attachment → execution → persistence → local admin (one host)' });
        lines.push({ k: 'log', t: '05  lateral attempt: SMB to 3 servers denied by segmentation' });
        lines.push({ k: 'res', t: '5 of 6 stages  ·  1 host encrypted  ·  3 servers safe  ·  restore tested 40 minutes' });
        verdict = { ok: true, text: { ar: 'القطع المتأخر: جهاز واحد اتأثر بدل أربعة.', en: 'A late cut: one host affected instead of four.' } };
        state = [{ k: 'stages', v: '5 of 6' }, { k: 'hosts', v: '1 of 4' }, { k: 'restore', v: '40 min, tested' }];
        metrics = { stages: '5/6', impact: '1 host', code: 'limited' };
      } else {
        lines.push({ k: 'log', t: 'every link has a control: gateway, macro policy, EDR, least privilege, segmentation, immutable backup' });
        lines.push({ k: 'log', t: '01  blocked at the gateway  ·  02-06 never attempted' });
        lines.push({ k: 'res', t: '0 stages  ·  one alert, one blocked message, no incident' });
        verdict = { ok: false, text: { ar: 'الطبقات منعت السلسلة قبل أول حلقة.', en: 'The layers stopped the chain before the first link.' } };
        state = [
          { k: 'stages', v: '0 of 6' },
          { k: 'controls', v: '6, one per link' },
          { k: 'incident', v: 'none opened' },
          { k: 'lesson', v: 'one failure does not collapse the rest' }
        ];
        metrics = { stages: '0/6', impact: 'none', code: 'layered' };
      }
    } else {
      lines.push({ k: 'log', t: 'gateway  attachment blocked  ·  macro policy  ·  EDR process tree  ·  least privilege  ·  segmentation  ·  immutable backup' });
      lines.push({ k: 'log', t: '01  blocked at the gateway  ·  attacker retries with a link  ·  link rewritten and blocked' });
      lines.push({ k: 'log', t: '02  a second attempt via USB: EDR blocks the script, host isolated in 40 seconds' });
      lines.push({ k: 'res   two attempts, 0 stages completed, 0 files affected, 2 alerts' });
      lines.push({ k: 'siem   both attempts linked to the same campaign, domain blocked for all users' });
      verdict = { ok: false, text: { ar: 'محاولتان، صفر حلقات مكتملة، وصفر ملفات متأثرة.', en: 'Two attempts, zero stages completed, zero files affected.' } };
      state = [
        { k: 'stages', v: '0 of 6' },
        { k: 'attempts', v: '2, both blocked' },
        { k: 'files_affected', v: '0' },
        { k: 'backup', v: 'immutable, restore tested' }
      ];
      metrics = { stages: '0/6', impact: 'none', code: 'defended' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

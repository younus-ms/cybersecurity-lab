// المحطة 79 — سجلات التدقيق: مين بيقرا السجل؟
// الفكرة: سجل بلا مراجعة = سجل بلا قيمة. المحطة بتوريك إزاي سجل تدقيق محمي
// ومراجَع بيكشف تعديل صلاحيات، وسجل قابل للتعديل بيمسح نفسه.
SEC.define({
  num: 79, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'سجلات التدقيق: مين بيقرا السجل؟', en: 'Audit logs: who actually reads them?' },
  subtitle: { ar: 'سجل محمي ومراجَع', en: 'A protected, reviewed log' },
  card: {
    ar: 'سجل تدقيق على نفس السيرفر بنفس صلاحية المسؤول بيتعدّل بسهولة. السجل المفيد: خارج الجهاز، للكتابة فقط، وفيه مراجعة دورية بشرية أو آلية.',
    en: 'An audit log on the same server with the same admin rights is easy to edit. A useful log sits off the host, is append-only, and gets a periodic human or automated review.'
  },
  fact: {
    ar: 'السجل لازم يجاوب: <b>مين</b> عمل إيه، <b>إمتى</b>، <b>من فين</b>، و<b>هل نجح</b>. ويبقى مفيدًا لو: <b>خارج الجهاز</b> (لو الجهاز اتشفر السجل بيفضل)، <b>للإضافة فقط</b> (مفيش حذف)، و<b>مراجَع</b> (قاعدة أو شخص بيقراه). وسجل المسؤول عن التعديل لازم يكون منفصلًا عن صلاحية التعديل نفسها.',
    en: 'The log must answer: <b>who</b> did what, <b>when</b>, <b>from where</b>, and <b>did it succeed</b>. It stays useful only if it is <b>off the host</b> (so it survives encryption), <b>append-only</b> (nothing deleted), and <b>reviewed</b> (a rule or a person reads it). The log admin must be separate from the permission being logged.'
  },
  tryThis: {
    ar: 'جرّب السجل المحلي وشوفه بيتعدّل. بعدها فعّل الدفاع: سجل خارجي للإضافة فقط مع مراجعة آلية.',
    en: 'Run the local log and watch it get edited. Then switch the defence on: an off-host append-only log with automated review.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> سجل بلا مراجعة وحماية مش دليل. <b>خارج الجهاز + للإضافة فقط + مراجعة</b> هو السجل المفيد.',
    en: '<b>Takeaway:</b> an unprotected, unread log is not evidence. <b>Off-host + append-only + reviewed</b> is the useful log.'
  },
  source: { label: 'NIST SP 800-92 — Guide to Computer Security Log Management', url: 'https://csrc.nist.gov/pubs/sp/800/92/final' },
  mitre: 'T1070',
  target: {
    name: { ar: 'سجل تدقيق على السيرفر', en: 'An audit log on the server' },
    url: 'gov://host-dc01/audit.log',
    stack: { ar: 'سجل محلي بصلاحية المسؤول', en: 'a local log with admin write access' },
    holds: { ar: 'دليل من غيّر الصلاحيات', en: 'the evidence of who changed permissions' }
  },
  control: {
    name: { ar: 'سجل خارجي للإضافة فقط ومراجَع', en: 'An off-host append-only reviewed log' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'السجل بيتبعت فورًا لخادم منفصل للكتابة فقط، وصلاحية قراءته في فريق منفصل عن فريق السيرفرات، وقواعد بتنبّه على تعديل الصلاحيات ومهام مراجعة أسبوعية.',
      en: 'The log ships immediately to a separate append-only collector, read access sits with a team separate from the server team, and rules alert on permission changes with a weekly review task.'
    }
  },
  payload: {
    label: { ar: 'حالة السجل', en: 'log state' },
    value: 'سجل محلي',
    presets: [
      { label: { ar: 'سجل محلي', en: 'local log' }, value: 'سجل محلي' },
      { label: { ar: 'سجل خارجي بلا مراجعة', en: 'off-host, unread' }, value: 'سجل خارجي بلا مراجعة' },
      { label: { ar: 'خارجي ومراجَع', en: 'off-host and reviewed' }, value: 'خارجي ومراجَع' }
    ]
  },
  metrics: [
    { key: 'tamper', label: { ar: 'قابل للتعديل؟', en: 'tamperable?' } },
    { key: 'reviewed', label: { ar: 'مراجَع؟', en: 'reviewed?' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var local = /محلي/.test(t), norev = /بلا مراجعة/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'audit  event: permission change on the finance share  ·  log: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (local) {
        lines.push({ k: 'log', t: 'event written to C:\\Windows\\Logs\\audit.log  ·  same admin group can edit the file' });
        lines.push({ k: 'res', t: 'the admin who made the change also cleared the log  ·  no record remains' });
        lines.push({ k: 'note', t: { ar: 'السجل على نفس الجهاز بنفس الصلاحية: المهاجم بيمسح دليله بسهولة.', en: 'The log on the same host with the same rights: the attacker deletes their own evidence.' } });
        verdict = { ok: true, text: { ar: 'السجل اتعدّل: مفيش دليل على تغيير الصلاحية.', en: 'The log was edited: no evidence of the permission change.' } };
        state = [{ k: 'location', v: 'same host' }, { k: 'write_access', v: 'admin group' }, { k: 'event_retained', v: 'no' }];
        metrics = { tamper: 'yes', reviewed: 'no', code: 'erased' };
      } else {
        lines.push({ k: 'log', t: 'event shipped to the collector  ·  append-only  ·  retained 12 months' });
        lines.push({ k: 'res', t: 'the event is safe, but nobody reads the collector  ·  41 million events, zero reviews' });
        verdict = { ok: true, text: { ar: 'السجل محفوظ ومفيش حد بيقراه.', en: 'The log is preserved and nobody reads it.' } };
        state = [{ k: 'location', v: 'off-host collector' }, { k: 'append_only', v: 'yes' }, { k: 'reviews', v: '0 in 12 months' }];
        metrics = { tamper: 'no', reviewed: 'no', code: 'unread' };
      }
    } else {
      lines.push({ k: 'log', t: 'collector  append-only  ·  the server admin group has no read or delete rights' });
      lines.push({ k: 'log', t: 'rule 7410: permission change on a finance share → alert to the security team in 30s' });
      lines.push({ k: 'res', t: 'event captured with who, when, from where, and result  ·  reviewer confirmed within 2 hours' });
      lines.push({ k: 'log', t: 'weekly review task: sample 20 permission events, sign off or escalate' });
      lines.push({ k: 'siem   the attempt to clear a local log would alert on the collector side as a gap in the stream' });
      verdict = { ok: false, text: { ar: 'السجل محمي ومراجَع: الحدث اتحفظ واتقرا في ساعتين.', en: 'The log is protected and reviewed: the event was kept and read within two hours.' } };
      state = [
        { k: 'collector', v: 'off-host, append-only' },
        { k: 'separation', v: 'admin cannot read or delete' },
        { k: 'review', v: 'weekly, signed' },
        { k: 'event', v: 'captured + reviewed in 2h' }
      ];
      metrics = { tamper: 'no', reviewed: 'yes', code: 'evidence' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

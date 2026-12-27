// المحطة 66 — إعادة بناء الخط الزمني من آثار الملفات.
// الفكرة: كل ملف عنده أربعة تواريخ (MACTIME)، والمهاجم بيحاول يغيّرها (timestomp).
// المحطة بتوريك إزاي تعيد بناء القصة من التواريخ وإزاي تكتشف التلاعب.
SEC.define({
  num: 66, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'الخط الزمني من آثار الملفات', en: 'A timeline rebuilt from file artefacts' },
  subtitle: { ar: 'أربعة تواريخ وتلاعب محتمل', en: 'Four timestamps and possible tampering' },
  card: {
    ar: 'كل ملف عنده وقت تعديل ووقت وصول ووقت تغيير البيانات الوصفية ووقت الإنشاء. لو الأربعة مش منطقيين مع بعض، فيه تلاعب — أو الملف اتحط من مكان تاني.',
    en: 'Every file carries modified, accessed, metadata-changed and created times. When the four do not agree, either the file was tampered with or it arrived from somewhere else.'
  },
  fact: {
    ar: '<b>MACTIME</b>: M = modified (تغيّر المحتوى)، A = accessed، C = changed (تغيّرت البيانات الوصفية)، B = born (اتخلق). المهاجم بيستخدم أدوات لنسخ تواريخ ملف قديم على ملف جديد (<b>timestomping</b>). لكن التلاعب بيسيب أثر: ترتيب غير منطقي، أو تواريخ أقدم من تثبيت النظام نفسه.',
    en: '<b>MACTIME</b>: M = modified (content), A = accessed, C = changed (metadata), B = born (created). Attackers copy an old file\'s timestamps onto a new one (<b>timestomping</b>). Tampering leaves a trace: an impossible order, or timestamps older than the OS install itself.'
  },
  tryThis: {
    ar: 'جرّب قراءة التواريخ كأنها سليمة وشوف النتيجة. بعدها فعّل الدفاع: فحص منطقية التواريخ ومقارنتها بوقت تثبيت النظام.',
    en: 'Read the timestamps as if they were honest and see where it leads. Then switch the defence on: a consistency check against the OS install time.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التاريخ الواحد مش دليل، لكن <b>ترتيب التواريخ</b> بيكشف التلاعب. رتّب الأحداث، وابحث عن المستحيل.',
    en: '<b>Takeaway:</b> one timestamp proves little, but the <b>order of timestamps</b> exposes tampering. Sort the events and look for the impossible.'
  },
  source: { label: 'NIST SP 800-86 — Forensic techniques in incident response', url: 'https://csrc.nist.gov/pubs/sp/800/86/final' },
  mitre: 'T1070.006',
  target: {
    name: { ar: 'نظام ملفات جهاز مصاب', en: 'The filesystem of an infected host' },
    url: 'ir://host-ws14/timeline',
    stack: { ar: 'NTFS مع سجل التثبيت', en: 'NTFS with the install record' },
    holds: { ar: 'تواريخ كل ملف', en: 'the timestamps of every file' }
  },
  control: {
    name: { ar: 'فحص منطقية التواريخ', en: 'A timestamp consistency check' },
    layer: { ar: 'طبقة التحقيق', en: 'the forensics layer' },
    how: {
      ar: 'التقرير بيرتّب الأحداث كلها في خط زمني واحد، وبيقارن كل تاريخ بوقت تثبيت النظام وبآخر تحديث معروف، وبيعلّم أي ملف تواريخه أقدم من النظام أو غير متسقة.',
      en: 'The report sorts every event into one timeline, compares each timestamp against the OS install time and the last known update, and flags any file older than the system or internally inconsistent.'
    }
  },
  payload: {
    label: { ar: 'طريقة القراءة', en: 'reading method' },
    value: 'تاريخ واحد فقط',
    presets: [
      { label: { ar: 'تاريخ واحد فقط', en: 'one timestamp' }, value: 'تاريخ واحد فقط' },
      { label: { ar: 'الأربعة تواريخ', en: 'all four' }, value: 'الأربعة تواريخ' },
      { label: { ar: 'خط زمني مع فحص منطقية', en: 'timeline with consistency check' }, value: 'خط زمني مع فحص' }
    ]
  },
  metrics: [
    { key: 'events', label: { ar: 'أحداث مرتبة', en: 'events sorted' } },
    { key: 'flags', label: { ar: 'تلاعب', en: 'tampering' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var one = /تاريخ واحد/.test(t), four = /الأربعة/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'timeline  host-ws14  ·  mode: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (one) {
        lines.push({ k: 'log', t: 'updater.exe  M=2021-03-14 09:12  → looks like an old system file' });
        lines.push({ k: 'res', t: 'analyst concludes the file predates the incident  ·  file is excluded' });
        lines.push({ k: 'log', t: 'reality   B (created) = 2026-12-26 01:20  ·  M was copied from a system file' });
        lines.push({ k: 'note', t: { ar: 'تاريخ التعديل بس كان كافي يخدع. تاريخ الإنشاء كان بيفضح كل حاجة.', en: 'The modified time alone was enough to deceive. The created time exposed everything.' } });
        verdict = { ok: true, text: { ar: 'تاريخ واحد خدع التحقيق.', en: 'One timestamp fooled the investigation.' } };
        state = [{ k: 'read', v: 'modified only' }, { k: 'conclusion', v: 'file excluded (wrong)' }, { k: 'real_created', v: '01:20 (hidden)' }];
        metrics = { events: '1', flags: '0', code: 'deceived' };
      } else if (four) {
        lines.push({ k: 'log', t: 'updater.exe  M=2021-03-14 09:12  A=2021-03-14 09:12  C=2026-12-26 01:20  B=2026-12-26 01:20' });
        lines.push({ k: 'res', t: 'inconsistency visible, but not evaluated against the rest of the timeline' });
        lines.push({ k: 'note', t: { ar: 'التناقض ظاهر، لكن من غير ترتيب مع باقي الأحداث مش هتعرف هو جزء من إيه.', en: 'The inconsistency is visible, but without sorting it against everything else you cannot tell what it belongs to.' } });
        verdict = { ok: false, text: { ar: 'التناقض اتشاف، والسياق ناقص.', en: 'The inconsistency is seen, the context is missing.' } };
        state = [{ k: 'read', v: 'all four timestamps' }, { k: 'inconsistency', v: 'M older than B' }, { k: 'timeline', v: 'not built' }];
        metrics = { events: '4', flags: '1', code: 'partial' };
      } else {
        lines.push({ k: 'log', t: 'sort  1,240 events  ·  install time 2026-11-02  ·  every file compared' });
        lines.push({ k: 'log', t: '01:19  browser writes invoice.zip to Downloads' });
        lines.push({ k: 'log', t: '01:20  updater.exe created, M backdated to 2021-03-14 (flagged)' });
        lines.push({ k: 'log', t: '01:21  Run key written  ·  01:22 outbound connection' });
        lines.push({ k: 'res', t: '3 flags: 2 files with M older than the OS install, 1 with M older than B' });
        verdict = { ok: false, text: { ar: 'خط زمني كامل، والتلاعب واضح في ثلاث ملفات.', en: 'A complete timeline, with tampering visible on three files.' } };
        state = [{ k: 'events', v: '1,240 sorted' }, { k: 'flags', v: '3' }, { k: 'install_time', v: '2026-11-02' }];
        metrics = { events: '1240', flags: '3', code: 'rebuilt' };
      }
    } else {
      lines.push({ k: 'log', t: 'sort  1,240 events  ·  baseline: install 2026-11-02, last patch 2026-12-19' });
      lines.push({ k: 'log', t: 'flag   updater.exe: M=2021-03-14 older than install  → timestomping' });
      lines.push({ k: 'log', t: 'flag   svchost.dll: C after B by 3 seconds, M identical to a system file' });
      lines.push({ k: 'log', t: 'link   01:20 created → 01:21 Run key → 01:22 outbound  ·  chain confirmed' });
      lines.push({ k: 'res   timeline exported as evidence  ·  3 tampered files documented with the rule that caught each' });
      verdict = { ok: false, text: { ar: 'التلاعب اتكشف بقاعدة منطقية، مش بالحدس.', en: 'Tampering was caught by a consistency rule, not by intuition.' } };
      state = [
        { k: 'baseline', v: 'install + last patch' },
        { k: 'flags', v: '3 files (rule-based)' },
        { k: 'chain', v: 'created → persistence → network' },
        { k: 'export', v: 'timeline attached as evidence' }
      ];
      metrics = { events: '1240', flags: '3', code: 'documented' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

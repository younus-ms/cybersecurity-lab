// المحطة 67 — سلسلة الحفظ: مين لمس الدليل وإمتى.
// الفكرة: الدليل بيفقد قيمته لو مفيش سجل يوضّح كل انتقال ليه. المحطة بتوريك
// إزاي سلسلة ناقصة بتلغي دليلًا سليمًا تقنيًا.
SEC.define({
  num: 67, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'سلسلة الحفظ: مين لمس الدليل وإمتى', en: 'Chain of custody: who touched the evidence, and when' },
  subtitle: { ar: 'نموذج موقّع لكل انتقال', en: 'A signed form for every transfer' },
  card: {
    ar: 'صورة قرص سليمة بهاش متطابق بتساوي صفر لو مفيش سجل يقول مين أخدها ومين نقلها وفين كانت. السلسلة هي اللي بتخلي الدليل مقبولًا.',
    en: 'A sound image with a matching hash is worth nothing without a record of who took it, who moved it and where it was kept. The chain is what makes evidence acceptable.'
  },
  fact: {
    ar: 'كل انتقال بيتسجّل: <b>مين</b> (اسم ووظيفة)، <b>إمتى</b> (تاريخ ووقت)، <b>إيه</b> (الوصف والهاش)، و<b>ليه</b> (سبب النقل). التخزين في مكان مقفول ومحدود الوصول، وأي فتح للدليل بيتم في نسخة عمل لا في الأصل.',
    en: 'Every transfer records <b>who</b> (name and role), <b>when</b> (date and time), <b>what</b> (description and hash), and <b>why</b> (transfer reason). Storage is locked with limited access, and any examination happens on a working copy, never the original.'
  },
  tryThis: {
    ar: 'جرّب دليلًا بلا سجل وشوف قيمته في تحقيق أو محكمة. بعدها فعّل الدفاع: نموذج موقّع لكل خطوة، وتخزين مقفول.',
    en: 'Run evidence with no record and see what it is worth in an investigation or a court. Then switch the defence on: a signed form at every step and locked storage.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الدليل مش الملف، الدليل هو الملف + السجل. <b>نموذج موقّع وتخزين مقفول</b> بيخلّي الدليل صالح للاستخدام.',
    en: '<b>Takeaway:</b> the evidence is not the file; it is the file plus the record. <b>A signed form and locked storage</b> keep it usable.'
  },
  source: { label: 'NIST SP 800-86 — Forensic techniques in incident response', url: 'https://csrc.nist.gov/pubs/sp/800/86/final' },
  mitre: 'T1070',
  target: {
    name: { ar: 'مخزن الأدلة', en: 'The evidence store' },
    url: 'ir://evidence/store',
    stack: { ar: 'خزانة مقفولة، ثلاثة مفاتيح', en: 'a locked cabinet with three keys' },
    holds: { ar: 'صور الأقراص والذاكرة', en: 'disk and memory images' }
  },
  control: {
    name: { ar: 'نموذج حفظ موقّع وتخزين محدود', en: 'A signed custody form with restricted storage' },
    layer: { ar: 'طبقة التحقيق', en: 'the forensics layer' },
    how: {
      ar: 'كل دليل بيتسجّل في نموذج فيه الهاش والمسؤول، وكل انتقال بيتوقّع، والوصول محدود بقائمة أسماء، والفحص على نسخة عمل مع تسجيل كل فتح.',
      en: 'Each item is logged with its hash and handler, every transfer is signed, access is limited to a named list, and examination happens on a working copy with every opening recorded.'
    }
  },
  payload: {
    label: { ar: 'حالة السلسلة', en: 'custody state' },
    value: 'بلا سجل',
    presets: [
      { label: { ar: 'بلا سجل', en: 'no record' }, value: 'بلا سجل' },
      { label: { ar: 'سجل جزئي', en: 'partial record' }, value: 'سجل جزئي' },
      { label: { ar: 'سلسلة كاملة', en: 'full chain' }, value: 'سلسلة كاملة' }
    ]
  },
  metrics: [
    { key: 'gaps', label: { ar: 'فجوات', en: 'gaps' } },
    { key: 'usable', label: { ar: 'صالحة؟', en: 'usable?' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var none = /بلا سجل/.test(t), partial = /جزئي/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'custody  item EV-014 (disk image, 512 GB)  ·  state: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (none) {
        lines.push({ k: 'log', t: 'item taken by an engineer  ·  stored on a shared drive  ·  no form, no hash recorded' });
        lines.push({ k: 'res', t: 'three people downloaded the image  ·  one made a working copy on a laptop' });
        lines.push({ k: 'log', t: 'review  cannot prove the image matches the disk at collection time' });
        lines.push({ k: 'note', t: { ar: 'الصورة ممكن تكون سليمة تمامًا، لكن مفيش طريقة تثبت ده. القيمة القانونية صفر.', en: 'The image may be perfectly sound, but there is no way to prove it. Its legal value is zero.' } });
        verdict = { ok: true, text: { ar: 'دليل بلا سلسلة: مش قابل للاستخدام.', en: 'Evidence with no chain: unusable.' } };
        state = [{ k: 'form', v: 'none' }, { k: 'hash', v: 'not recorded' }, { k: 'access', v: 'unrestricted' }, { k: 'admissibility', v: 'none' }];
        metrics = { gaps: '4', usable: 'no', code: 'void' };
      } else {
        lines.push({ k: 'log', t: 'form opened at collection  ·  hash recorded  ·  then two transfers with no signature' });
        lines.push({ k: 'res', t: 'gap of 6 hours between transfer 2 and 3  ·  location unknown' });
        verdict = { ok: true, text: { ar: 'سلسلة فيها فجوة: السؤال هيبقى عن الست ساعات.', en: 'A chain with a gap: the question becomes those six hours.' } };
        state = [{ k: 'form', v: 'opened' }, { k: 'hash', v: 'recorded' }, { k: 'transfers_unsigned', v: '2' }, { k: 'gap', v: '6 hours' }];
        metrics = { gaps: '2', usable: 'doubtful', code: 'gap' };
      }
    } else {
      lines.push({ k: 'log', t: 'EV-014  collected 01:04 by A. Hassan (IR)  ·  sha256 3f9c…a1 recorded' });
      lines.push({ k: 'log', t: 'transfer  01:20 → evidence locker, key 2 held by the IR lead, signed' });
      lines.push({ k: 'log', t: 'access    09:40 → working copy made, original resealed, access logged' });
      lines.push({ k: 'log', t: 'verify    working copy sha256 matches the original on every open' });
      lines.push({ k: 'res   chain complete: 5 entries, each with who, when, what and why' });
      verdict = { ok: false, text: { ar: 'سلسلة كاملة: خمس قيود موقّعة، والهاش بيتحقق كل مرة.', en: 'A complete chain: five signed entries, the hash verified every time.' } };
      state = [
        { k: 'entries', v: '5, all signed' },
        { k: 'hash', v: 'verified on each open' },
        { k: 'access_list', v: '3 named people' },
        { k: 'storage', v: 'locked, dual key' }
      ];
      metrics = { gaps: '0', usable: 'yes', code: 'admissible' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

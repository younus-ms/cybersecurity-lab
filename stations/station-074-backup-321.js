// المحطة 74 — النسخ الاحتياطي 3-2-1: النسخة اللي ما اتجرّبتش مش نسخة.
// الفكرة: الفدية بتضرب النسخ المتصلة كمان. المحطة بتوريك إزاي نسخة واحدة متصلة
// بتضيع مع الأصل، وإزاي 3-2-1 مع نسخة غير قابلة للتغيير بتنجّي الشركة.
SEC.define({
  num: 74, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'النسخ الاحتياطي 3-2-1: النسخة اللي ما اتجرّبتش مش نسخة', en: '3-2-1 backups: an untested copy is not a backup' },
  subtitle: { ar: 'ثلاث نسخ، وسيطان، وواحدة خارج الموقع', en: 'Three copies, two media, one off-site' },
  card: {
    ar: 'نسخة واحدة على نفس الشبكة بتتشفر مع الأصل. ثلاث نسخ، على وسيطين مختلفين، وواحدة خارج الموقع وغير قابلة للتغيير — ومعاها اختبار استعادة فعلي.',
    en: 'One copy on the same network gets encrypted with the original. Three copies, on two different media, one off-site and immutable, plus an actual restore test.'
  },
  fact: {
    ar: '<b>3-2-1</b>: ثلاث نسخ من البيانات، على وسيطين مختلفين، وواحدة خارج الموقع. والمهم كمان: <b>غير قابلة للتغيير</b> (immutable) بحيث مفيش حساب — ولا مسؤول — يقدر يمسحها في نافذة الاحتفاظ، و<b>اختبار استعادة</b> دوري بيقيس الزمن الفعلي للرجوع.',
    en: '<b>3-2-1</b>: three copies of the data, on two different media, one off-site. Equally important: <b>immutable</b>, so no account, not even an admin, can delete it inside the retention window, and a <b>restore test</b> that measures the real recovery time.'
  },
  tryThis: {
    ar: 'جرّب النسخ الثلاثة وشوف مين بينجو من الفدية. بعدها فعّل الدفاع: نسخة غير قابلة للتغيير مع اختبار استعادة موثّق.',
    en: 'Try the three setups and see which survives ransomware. Then switch the defence on: an immutable copy with a recorded restore test.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> النسخة المتصلة جزء من الضحية. <b>3-2-1 + عدم قابلية التغيير + اختبار استعادة</b> هو اللي بيرجّع الشركة.',
    en: '<b>Takeaway:</b> a connected copy is part of the victim. <b>3-2-1 + immutability + a restore test</b> is what brings the company back.'
  },
  source: { label: 'CISA — Data Backup Options / #StopRansomware', url: 'https://www.cisa.gov/stopransomware/ransomware-guide' },
  mitre: 'T1490',
  target: {
    name: { ar: 'النسخ الاحتياطي للشركة', en: 'The company backups' },
    url: 'gov://backups',
    stack: { ar: 'نسخة واحدة على مشاركة شبكية', en: 'one copy on a network share' },
    holds: { ar: 'قدرة الشركة على الرجوع', en: 'the company ability to recover' }
  },
  control: {
    name: { ar: '3-2-1 مع نسخة غير قابلة للتغيير', en: '3-2-1 with an immutable copy' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'ثلاث نسخ (الأساسي، محلي، خارج الموقع)، ونسخة خارج الموقع غير قابلة للتغيير لمدة 30 يومًا بحساب منفصل، واختبار استعادة ربع سنوي موثّق بزمن استرجاع فعلي.',
      en: 'Three copies (primary, local, off-site), the off-site one immutable for 30 days under a separate account, and a quarterly restore test recorded with the actual recovery time.'
    }
  },
  payload: {
    label: { ar: 'إعداد النسخ', en: 'backup setup' },
    value: 'نسخة واحدة على الشبكة',
    presets: [
      { label: { ar: 'نسخة واحدة على الشبكة', en: 'one network copy' }, value: 'نسخة واحدة على الشبكة' },
      { label: { ar: 'ثلاث نسخ متصلة', en: 'three connected copies' }, value: 'ثلاث نسخ متصلة' },
      { label: { ar: '3-2-1 غير قابلة للتغيير', en: '3-2-1 immutable' }, value: '3-2-1 غير قابلة للتغيير' }
    ]
  },
  metrics: [
    { key: 'copies', label: { ar: 'نسخ', en: 'copies' } },
    { key: 'restore', label: { ar: 'استعادة', en: 'restore' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var one = /نسخة واحدة/.test(t), three = /ثلاث نسخ/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'ransomware hits the file server  ·  backups: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (one) {
        lines.push({ k: 'log', t: 'backup job  nightly → \\\\fileserver\\backup  ·  same domain account' });
        lines.push({ k: 'res', t: 'the ransomware encrypted the backup share with the same credentials' });
        lines.push({ k: 'log', t: 'restore attempt  no valid copy  ·  last good backup: none' });
        lines.push({ k: 'note', t: { ar: 'النسخة كانت على نفس الشبكة وبنفس الحساب، فضربت مع الأصل.', en: 'The copy sat on the same network with the same account, so it was hit with the original.' } });
        verdict = { ok: true, text: { ar: 'نسخة واحدة متصلة: مفيش رجوع.', en: 'One connected copy: nothing to restore.' } };
        state = [{ k: 'copies', v: '1' }, { k: 'immutable', v: 'no' }, { k: 'separate_account', v: 'no' }, { k: 'restore', v: 'impossible' }];
        metrics = { copies: '1', restore: 'none', code: 'lost' };
      } else {
        lines.push({ k: 'log', t: 'copies  3: production, NAS, and a cloud bucket mounted as a drive' });
        lines.push({ k: 'res', t: 'the cloud bucket was mounted with write access  ·  encrypted too' });
        lines.push({ k: 'log', t: 'restore  one copy survived but was never tested  ·  restore fails on a missing key' });
        verdict = { ok: true, text: { ar: 'ثلاث نسخ، وكلها قابلة للكتابة — والاستعادة فشلت.', en: 'Three copies, all writable, and the restore failed.' } };
        state = [{ k: 'copies', v: '3' }, { k: 'immutable', v: 'no' }, { k: 'restore_tested', v: 'never' }, { k: 'restore', v: 'failed (missing key)' }];
        metrics = { copies: '3', restore: 'failed', code: 'false comfort' };
      }
    } else {
      lines.push({ k: 'log', t: 'copies  3: production, local NAS, off-site object store' });
      lines.push({ k: 'log', t: 'off-site  immutable 30 days, separate account, no delete permission for the domain admin' });
      lines.push({ k: 'res', t: 'ransomware encrypted production and the NAS  ·  off-site untouched' });
      lines.push({ k: 'log', t: 'restore  quarterly test recorded: 412 GB in 3h 40m  ·  verified against checksums' });
      lines.push({ k: 'siem   backup failure alert  ·  restore test overdue alert at 100 days' });
      verdict = { ok: false, text: { ar: 'النسخة الخارجية غير قابلة للتغيير، والاستعادة متجرّبة بزمن معروف.', en: 'The off-site copy is immutable, and the restore is tested with a known time.' } };
      state = [
        { k: 'copies', v: '3 (2 media, 1 off-site)' },
        { k: 'immutable', v: '30 days' },
        { k: 'restore_test', v: 'quarterly, 3h 40m recorded' },
        { k: 'recovered', v: 'production restored same day' }
      ];
      metrics = { copies: '3', restore: 'tested', code: 'recovered' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

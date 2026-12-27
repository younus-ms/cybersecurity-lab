// المحطة 45 — تحليل ساكن: تقرا الملف قبل ما تشغّله.
// الفكرة: قبل أي تشغيل، فيه إشارات في الملف نفسه: نصوص، دوال مستوردة، توقيع، وحجم.
// الدفاع: فحص قبل التنفيذ (allowlisting)، وتوقيع رقمي مطلوب، وحجب المؤشرات المعروفة.
SEC.define({
  num: 45, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'تحليل ساكن: إيه اللي جوّه الملف؟', en: 'Static analysis: what is inside the file?' },
  subtitle: { ar: 'قبل ما تدوس عليه', en: 'before you click it' },
  card: {
    ar: 'قبل التنفيذ، الملف بيقول كتير: نصوص مكتوبة جوّه، دوال شبكة مستوردة، توقيع ناقص، وتشويش. التحليل الساكن بيقرا ده بدون ما يشغّل حاجة.',
    en: 'Before it runs, the file says a lot: embedded strings, imported network functions, a missing signature, obfuscation. Static analysis reads all that without executing anything.'
  },
  fact: {
    ar: 'الملف التنفيذي فيه جدول استيراد (imports) بيقول بينادي إيه من النظام: <code>CreateRemoteThread</code> و<code>VirtualAllocEx</code> معناهم حقن عملية، <code>WinHttpOpen</code> معناها اتصال شبكة. والنصوص (strings) بتكشف عناوين وأوامر. وفيه حاجات بتدل على تشويش: نسبة تشفير عالية، وقسم باسم غريب، وتوقيع ناقص أو منتهي.',
    en: 'A binary carries an import table naming what it calls: <code>CreateRemoteThread</code> and <code>VirtualAllocEx</code> suggest process injection, <code>WinHttpOpen</code> suggests network access. Strings reveal addresses and commands. Obfuscation leaves its own traces: a high entropy section, oddly named sections, a missing or expired signature.'
  },
  tryThis: {
    ar: 'شغّل الفحص وشوف المؤشرات. بعدها فعّل الدفاع: سياسة «الملفات الموقّعة فقط» بتمنع التنفيذ أصلًا، والتوقيع بيتحقق قبل التشغيل.',
    en: 'Run the check and read the indicators. Then switch the defence on: a signed-binaries-only policy blocks execution outright, and the signature is verified before launch.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التحليل الساكن رخيص وسريع: <b>imports</b> و<b>strings</b> و<b>التوقيع</b> و<b>الإنتروبيا</b>. وأقوى دفاع عملي: <b>قائمة تطبيقات مسموحة</b> — اللي مش مسموح ما بيشتغلش مهما كان.</br>',
    en: '<b>Takeaway:</b> static analysis is cheap and fast: <b>imports</b>, <b>strings</b>, <b>signature</b> and <b>entropy</b>. The strongest practical control is an <b>application allowlist</b>: what is not allowed never runs, whatever it is.'
  },
  source: { label: 'MITRE ATT&CK T1027 — Obfuscated Files or Information', url: 'https://attack.mitre.org/techniques/T1027/' },
  mitre: 'T1027',
  target: {
    name: { ar: 'ملف مشتبه به على جهاز موظف', en: 'A suspicious file on a workstation' },
    url: 'file://C:/Users/m.salem/Downloads/invoice.exe',
    stack: { ar: 'Windows 11، ملف 412 كيلو، بدون توقيع', en: 'Windows 11, a 412 KB file, unsigned' },
    holds: { ar: 'قرار: يتشغّل ولا لأ', en: 'the decision: run it or not' }
  },
  control: {
    name: { ar: 'تطبيقات مسموحة + توقيع مطلوب', en: 'Application allowlist + required signature' },
    layer: { ar: 'طبقة التنفيذ', en: 'the execution layer' },
    how: {
      ar: 'WDAC بقائمة تطبيقات مسموحة: أي ملف مش موقّع من ناشر معروف ما بيشتغلش. والتوقيع بيتحقق منه النظام قبل التشغيل، مش بعد ما العملية تبدأ.',
      en: 'WDAC with an application allowlist: a file not signed by a known publisher does not run. The signature is verified by the system before launch, not after the process starts.'
    }
  },
  payload: {
    label: { ar: 'الملف المفحوص', en: 'the file inspected' },
    value: 'invoice.exe',
    presets: [
      { label: { ar: 'الملف المشتبه به', en: 'the suspicious file' }, value: 'invoice.exe' },
      { label: { ar: 'أداة معروفة', en: 'a known tool' }, value: '7zFM.exe' }
    ]
  },
  metrics: [
    { key: 'imports', label: { ar: 'دوال خطرة', en: 'risky imports' } },
    { key: 'entropy', label: { ar: 'الإنتروبيا', en: 'entropy' } },
    { key: 'signed', label: { ar: 'توقيع', en: 'signature' } }
  ],
  run: function (p) {
    var f = (p.payload || '').trim();
    var bad = /invoice\.exe/i.test(f);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: '$ strings -n 8 ' + f + '  |  objdump -p ' + f + '  |  osslsigncode verify ' + f });

    if (!p.defended) {
      if (bad) {
        lines.push({ k: 'log', t: 'imports  CreateRemoteThread, VirtualAllocEx, WinHttpOpen, CryptEncrypt, IsDebuggerPresent' });
        lines.push({ k: 'log', t: 'strings  http://203.0.113.44/a.ps1  ·  .locked  ·  vssadmin delete shadows  ·  TaskScheduler' });
        lines.push({ k: 'log', t: 'sections .text entropy 7.94/8.00 (packed)  ·  section name "UPX0" removed  ·  overlay 96 KB' });
        lines.push({ k: 'res', t: 'signature: none  ·  compiler timestamp 2026-12-25 02:14  ·  412 KB for a "PDF invoice"' });
        lines.push({ k: 'note', t: { ar: 'المؤشرات كلها في الملف نفسه: حقن عملية، اتصال شبكة، أمر حذف ظل، وتشويش. مفيش داعي تشغّله عشان تعرف.', en: 'Every indicator is inside the file: process injection, network access, a shadow-deletion command and packing. You do not need to run it to know.' } });
        verdict = { ok: true, text: { ar: 'الملف بيعلن عن نفسه: مؤشرات كافية لرفضه قبل التشغيل.', en: 'The file announces itself: enough indicators to refuse it before launch.' } };
        state = [
          { k: 'imports', v: 'CreateRemoteThread, VirtualAllocEx, WinHttpOpen, CryptEncrypt' },
          { k: 'strings', v: '203.0.113.44/a.ps1, .locked, vssadmin delete shadows' },
          { k: 'entropy', v: '.text 7.94 (packed)' },
          { k: 'signature', v: 'none' }
        ];
        metrics = { imports: '5', entropy: '7.94', signed: '✘' };
      } else {
        lines.push({ k: 'res', t: 'imports: standard Win32  ·  strings: none suspicious  ·  signature: valid (7-Zip, CN=Igor Pavlov)' });
        verdict = { ok: false, text: { ar: 'ملف معروف وموقّع: المؤشرات نظيفة.', en: 'A known, signed file: the indicators are clean.' } };
        state = [{ k: 'signature', v: 'valid' }, { k: 'entropy', v: '6.12' }];
        metrics = { imports: '0', entropy: '6.12', signed: '✔' };
      }
    } else {
      lines.push({ k: 'log', t: 'wdac   policy: only signed binaries from trusted publishers may run' });
      lines.push({ k: 'res', t: 'execution blocked  ·  "invoice.exe" is not signed by a trusted publisher' });
      lines.push({ k: 'log', t: 'edr    hash 9f3ac1… submitted; no execution attempted' });
      lines.push({ k: 'note', t: { ar: 'القرار ما كانش «نشغّله ونتابع»: التنفيذ نفسه ممنوع. التحليل الساكن بيديك السبب، والسياسة بتديك المنع.', en: 'The decision was not "run it and watch": execution itself is denied. Static analysis gives the reason, the policy gives the block.' } });
      verdict = { ok: false, text: { ar: 'التنفيذ ممنوع بالسياسة: الملف مش موقّع.', en: 'Execution denied by policy: the file is unsigned.' } };
      state = [
        { k: 'policy', v: 'WDAC allowlist, signed only' },
        { k: 'result', v: 'blocked before execution' },
        { k: 'indicators', v: 'unsigned, packed, injection imports' }
      ];
      metrics = { imports: '5', entropy: '7.94', signed: '✘' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

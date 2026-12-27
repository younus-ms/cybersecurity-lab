// المحطة 49 — حقن عملية: الكود بيعيش جوّه عملية موثوقة.
// الفكرة: بدل ملف تنفيذي مشبوه، الكود بيتكتب في ذاكرة عملية شرعية ويتنفّذ منها.
// الدفاع: EDR بيرصد الكتابة في ذاكرة عملية تانية + حماية LSASS + قيود على CreateRemoteThread.
SEC.define({
  num: 49, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'حقن عملية: الكود جوّه عملية موثوقة', en: 'Process injection: code living inside a trusted process' },
  subtitle: { ar: 'VirtualAllocEx ثم CreateRemoteThread', en: 'VirtualAllocEx, then CreateRemoteThread' },
  card: {
    ar: 'الكود بيتكتب في ذاكرة عملية شرعية (notepad أو svchost) ويتنفّذ منها. العملية اللي بتظهر في قائمة المهام موثوقة، والكود مش بتاعها.',
    en: 'Code is written into the memory of a legitimate process (notepad or svchost) and runs from there. The process in the task list is trusted; the code is not its own.'
  },
  fact: {
    ar: 'التسلسل المعروف: <code>OpenProcess</code> للحصول على مقبض، <code>VirtualAllocEx</code> لحجز ذاكرة في العملية التانية، <code>WriteProcessMemory</code> لكتابة الكود، <code>CreateRemoteThread</code> لتشغيله. كلها دوال ويندوز مشروعة — عشان كده الكشف بيعتمد على التسلسل والسياق، مش على الدالة وحدها.',
    en: 'The known sequence: <code>OpenProcess</code> for a handle, <code>VirtualAllocEx</code> to allocate memory in the other process, <code>WriteProcessMemory</code> to place the code, <code>CreateRemoteThread</code> to run it. All are legitimate Windows APIs, which is why detection looks at the sequence and context, not one call.'
  },
  tryThis: {
    ar: 'شغّل الحقن وشوف العملية الشرعية بقت بتنفّذ كودًا. بعدها فعّل الدفاع: EDR بيمنع الكتابة في ذاكرة عملية تانية، والـLSASS محمي.',
    en: 'Run the injection and watch a legitimate process execute foreign code. Then switch the defence on: EDR blocks writes into another process\'s memory, and LSASS is protected.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> اسم العملية مش دليل. <b>حماية ذاكرة العمليات</b> (Process Protection / Credential Guard)، و<b>EDR على تسلسل الحقن</b>، و<b>مراقبة LSASS</b> بتمنع الأخطر: سرقة بيانات الاعتماد.',
    en: '<b>Takeaway:</b> a process name is not evidence. <b>Process protection</b> (and Credential Guard), <b>EDR on the injection sequence</b> and <b>LSASS monitoring</b> stop the worst outcome: credential theft.'
  },
  source: { label: 'MITRE ATT&CK T1055 — Process Injection', url: 'https://attack.mitre.org/techniques/T1055/' },
  mitre: 'T1055',
  target: {
    name: { ar: 'جهاز مستخدم — عملية موثوقة', en: 'A workstation — a trusted process' },
    url: 'proc://svchost.exe',
    stack: { ar: 'Windows 11، EDR بدون قاعدة على تسلسل الحقن', en: 'Windows 11, EDR without an injection-sequence rule' },
    holds: { ar: 'سياق المستخدم والوصول للشبكة الداخلية', en: 'the user context and access to the internal network' }
  },
  control: {
    name: { ar: 'منع الكتابة في ذاكرة عملية تانية + حماية LSASS', en: 'Cross-process write blocked + LSASS protected' },
    layer: { ar: 'طبقة النظام', en: 'the operating system layer' },
    how: {
      ar: 'سياسة EDR بتمنع <code>VirtualAllocEx</code>+<code>WriteProcessMemory</code>+<code>CreateRemoteThread</code> على عمليات مش من نفس العائلة، وLSASS في وضع RunAsPPL، فقراءة ذاكرته بترفض.',
      en: 'An EDR policy blocks <code>VirtualAllocEx</code> plus <code>WriteProcessMemory</code> plus <code>CreateRemoteThread</code> across unrelated processes, and LSASS runs as a protected process (RunAsPPL), so reading its memory is refused.'
    }
  },
  payload: {
    label: { ar: 'العملية الهدف', en: 'the target process' },
    value: 'svchost.exe (pid 1124)',
    presets: [
      { label: { ar: 'عملية نظام', en: 'a system process' }, value: 'svchost.exe (pid 1124)' },
      { label: { ar: 'LSASS', en: 'LSASS' }, value: 'lsass.exe (pid 672)' },
      { label: { ar: 'متصفح', en: 'a browser' }, value: 'msedge.exe (pid 5312)' }
    ]
  },
  metrics: [
    { key: 'wrote', label: { ar: 'كتابة في الذاكرة', en: 'memory write' } },
    { key: 'exec', label: { ar: 'تنفيذ', en: 'executed' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var lsass = /lsass/i.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'OpenProcess(PROCESS_ALL_ACCESS, ' + SEC.ascii(t) + ')  →  handle 0x1c4' });

    if (!p.defended) {
      if (lsass) {
        lines.push({ k: 'log', t: 'VirtualAllocEx + WriteProcessMemory + CreateRemoteThread  ·  thread started in lsass.exe' });
        lines.push({ k: 'res', t: 'dump  lsass memory → 14 credential blobs (NTLM + Kerberos)' });
        lines.push({ k: 'log', t: 'runasppl  off  ·  no cross-process rule  ·  no alert' });
        verdict = { ok: true, text: { ar: 'ذاكرة LSASS اتقرأت: بيانات اعتماد الدومين كلها.', en: 'LSASS memory was read: the whole domain\'s credentials.' } };
        state = [{ k: 'target', v: t }, { k: 'access', v: 'PROCESS_ALL_ACCESS' }, { k: 'dumped', v: '14 credential blobs' }];
        metrics = { wrote: '✔', exec: '✔', code: 'dumped' };
      } else {
        lines.push({ k: 'log', t: 'VirtualAllocEx(size=64KB, PAGE_EXECUTE_READWRITE)  ·  WriteProcessMemory(0x2000)' });
        lines.push({ k: 'res', t: 'CreateRemoteThread → loader running inside ' + SEC.ascii(t) });
        lines.push({ k: 'log', t: 'tasklist shows ' + SEC.ascii(t) + ' (trusted name)  ·  no new process created' });
        verdict = { ok: true, text: { ar: 'الكود بيتنفّذ جوّه عملية موثوقة: مفيش عملية جديدة تلفت النظر.', en: 'The code runs inside a trusted process: no new process to notice.' } };
        state = [{ k: 'target', v: t }, { k: 'allocated', v: '64 KB RWX' }, { k: 'thread', v: 'CreateRemoteThread' }];
        metrics = { wrote: '✔', exec: '✔', code: 'running' };
      }
    } else {
      lines.push({ k: 'log', t: 'edr   sequence OpenProcess→VirtualAllocEx→WriteProcessMemory→CreateRemoteThread across unrelated processes → BLOCK' });
      lines.push({ k: 'res', t: 'VirtualAllocEx denied  ·  ACCESS_DENIED (policy: cross-process write)' });
      lines.push({ k: 'log', t: 'lsass RunAsPPL  ·  OpenProcess(PROCESS_VM_READ) on lsass → denied by the kernel' });
      lines.push({ k: 'siem  rule 7311: injection sequence from an unsigned binary → alert, process terminated' });
      verdict = { ok: false, text: { ar: 'الكتابة في ذاكرة عملية تانية ممنوعة، وLSASS محمي على مستوى النواة.', en: 'Cross-process writes are denied, and LSASS is protected at kernel level.' } };
      state = [
        { k: 'cross_process_write', v: 'blocked by policy' },
        { k: 'lsass', v: 'RunAsPPL (kernel-protected)' },
        { k: 'alert', v: 'rule 7311 fired' },
        { k: 'executed', v: 'nothing' }
      ];
      metrics = { wrote: '✘', exec: '—', code: 'denied' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 46 — تحليل سلوكي: تشغيل في صندوق رمل ومراقبة الأفعال.
// الفكرة: الملفات المشفّرة بتخبّي نواياها، لكن الأفعال بتفضحها: عمليات، شبكة، ملفات، سجل.
// الدفاع: EDR بسلوك + عزل عند أول مؤشر + حجب C2 المعروف.
SEC.define({
  num: 46, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'تحليل سلوكي: الأفعال بتفضح الملف', en: 'Behavioural analysis: actions give the file away' },
  subtitle: { ar: 'شغّله في صندوق رمل', en: 'run it in a sandbox' },
  card: {
    ar: 'صندوق رمل معزول، والملف بيتشغّل تحت مراقبة. النتيجة: عمليات اتولدت، اتصالات خرجت، ملفات اتكتبت، وسجل اتعدّل. ده الفعل، مش النية.',
    en: 'An isolated sandbox, with the file running under observation. The result: child processes, outbound connections, files written, registry changed. That is action, not intent.'
  },
  fact: {
    ar: 'التحليل السلوكي بيرصد الأنماط: عملية مكتب بتولّد PowerShell، اتصال دوري لعنوان واحد كل دقيقة، كتابة في مجلد بدء التشغيل، وحذف ظلال. كل نمط لوحده ممكن يكون عاديًا، والسلسلة مش عادية. ده الفرق بين «توقيع» و«سلوك».',
    en: 'Behavioural analysis watches patterns: an office process spawning PowerShell, a periodic connection to one address, writes into a startup folder, shadow deletion. Each pattern alone can be normal; the chain is not. That is the difference between a signature and behaviour.'
  },
  tryThis: {
    ar: 'شغّل التحليل وشوف التسلسل. بعدها فعّل الدفاع: EDR بيوقف عند أول سلسلة (Office → PowerShell)، والعزل بيقطع الشبكة.',
    en: 'Run the analysis and read the sequence. Then switch the defence on: EDR stops at the first chain (Office to PowerShell), and isolation cuts the network.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التوقيع بيمسك المعروف، والسلوك بيمسك الجديد. <b>EDR بقواعد سلوكية</b> + <b>عزل تلقائي</b> عند أول سلسلة مشروعة + <b>حجب C2</b> بيلغي معظم الحملات الجديدة.',
    en: '<b>Takeaway:</b> signatures catch what is known; behaviour catches what is new. <b>EDR with behavioural rules</b>, <b>automatic isolation</b> on the first suspicious chain, and <b>C2 blocking</b> defeat most new campaigns.'
  },
  source: { label: 'MITRE ATT&CK T1055 — Process Injection', url: 'https://attack.mitre.org/techniques/T1055/' },
  mitre: 'T1055',
  target: {
    name: { ar: 'صندوق رمل للتحليل', en: 'An analysis sandbox' },
    url: 'sandbox://win11-clean',
    stack: { ar: 'Windows 11 نظيف، أدوات مراقبة (procmon، sysmon، pcap)', en: 'clean Windows 11 with procmon, sysmon and pcap capture' },
    holds: { ar: 'لا شيء حقيقي — نسخة معزولة للتحليل', en: 'nothing real: an isolated copy for analysis' }
  },
  control: {
    name: { ar: 'EDR سلوكي + عزل تلقائي', en: 'Behavioural EDR + automatic isolation' },
    layer: { ar: 'طبقة الجهاز', en: 'the endpoint layer' },
    how: {
      ar: 'قاعدة EDR: عملية Office بتولّد PowerShell مع اتصال خارجي = عزل الجهاز فورًا وحجب الوجهة. القاعدة بتشتغل على التسلسل مش على الملف.',
      en: 'An EDR rule: an Office process spawning PowerShell with an outbound connection isolates the host immediately and blocks the destination. The rule works on the sequence, not on the file.'
    }
  },
  payload: {
    label: { ar: 'الأمر المراقَب', en: 'the action observed' },
    value: 'WINWORD.EXE → powershell.exe → 203.0.113.44:443',
    presets: [
      { label: { ar: 'سلسلة Office', en: 'Office chain' }, value: 'WINWORD.EXE → powershell.exe → 203.0.113.44:443' },
      { label: { ar: 'كتابة بدء التشغيل', en: 'startup write' }, value: 'reg add HKCU\\...\\Run /v Updater /d C:\\Users\\m\\a.exe' },
      { label: { ar: 'سلوك عادي', en: 'normal behaviour' }, value: 'EXCEL.EXE → read/write .xlsx' }
    ]
  },
  metrics: [
    { key: 'procs', label: { ar: 'عمليات فرعية', en: 'child processes' } },
    { key: 'net', label: { ar: 'اتصالات خارجة', en: 'outbound' } },
    { key: 'verdict', label: { ar: 'التصنيف', en: 'verdict' } }
  ],
  run: function (p) {
    var a = (p.payload || '').trim();
    var chain = /WINWORD/i.test(a) && /powershell/i.test(a);
    var persist = /reg add/i.test(a);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'sandbox  executing sample  ·  monitoring process, network, filesystem, registry' });

    if (!p.defended) {
      if (chain) {
        lines.push({ k: 'log', t: 'proc    WINWORD.EXE (pid 4021) → powershell.exe -nop -w hidden -c "…"' });
        lines.push({ k: 'log', t: 'net     TCP 10.0.2.15:49812 → 203.0.113.44:443  (every 60 s, 8,412 bytes)' });
        lines.push({ k: 'log', t: 'file    C:\\Users\\m\\AppData\\Local\\Temp\\a.ps1 written  ·  scheduled task "Updater" created' });
        lines.push({ k: 'res', t: 'behaviour  score 92/100  ·  classification: loader (in-memory, C2 beacon)' });
        lines.push({ k: 'note', t: { ar: 'مفيش توقيع معروف للملف، لكن السلسلة نفسها هي التوقيع: مكتب بيولّد PowerShell وبيتصل بعنوان واحد دوريًا.', en: 'The file has no known signature, but the chain is the signature: an office process spawning PowerShell with a periodic connection to one address.' } });
        verdict = { ok: true, text: { ar: 'سلوك واضح: مشغّل حمولة مع اتصال C2.', en: 'Clear behaviour: a loader with a C2 beacon.' } };
        state = [
          { k: 'parent', v: 'WINWORD.EXE' },
          { k: 'child', v: 'powershell.exe (hidden window)' },
          { k: 'network', v: '203.0.113.44:443, 60 s beacon' },
          { k: 'persistence', v: 'scheduled task "Updater"' },
          { k: 'files', v: 'a.ps1 in %TEMP%' }
        ];
        metrics = { procs: '1', net: '1', verdict: 'loader' };
      } else if (persist) {
        lines.push({ k: 'log', t: 'reg     HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater = C:\\Users\\m\\a.exe' });
        lines.push({ k: 'log', t: 'file    a.exe dropped in the user profile  ·  no network activity observed' });
        lines.push({ k: 'res', t: 'behaviour  score 71/100  ·  classification: persistence (Run key)' });
        verdict = { ok: true, text: { ar: 'استمرارية مسجّلة: مفتاح Run بيضمن التشغيل بعد إعادة البدء.', en: 'Persistence recorded: a Run key guarantees execution after reboot.' } };
        state = [{ k: 'registry', v: 'HKCU\\…\\Run\\Updater' }, { k: 'dropped', v: 'C:\\Users\\m\\a.exe' }];
        metrics = { procs: '0', net: '0', verdict: 'persistence' };
      } else {
        lines.push({ k: 'log', t: 'proc    EXCEL.EXE reads and writes .xlsx  ·  no child processes' });
        lines.push({ k: 'res', t: 'behaviour  score 4/100  ·  classification: benign office activity' });
        verdict = { ok: false, text: { ar: 'سلوك عادي: مفيش مؤشرات.', en: 'Normal behaviour: no indicators.' } };
        state = [{ k: 'children', v: 'none' }, { k: 'network', v: 'none' }];
        metrics = { procs: '0', net: '0', verdict: 'benign' };
      }
    } else {
      lines.push({ k: 'edr', t: 'rule 7001: office process → script interpreter with outbound connection' });
      if (chain || persist) {
        lines.push({ k: 'log', t: 'edr     process tree terminated at powershell.exe  ·  host isolated (network cut)' });
        lines.push({ k: 'res', t: 'host quarantined  ·  C2 203.0.113.44:443 blocked estate-wide' });
        lines.push({ k: 'log', t: 'siem    incident opened: loader, one host isolated, indicator pushed to the blocklist' });
        lines.push({ k: 'note', t: { ar: 'الإيقاف حصل عند أول سلسلة، قبل ما الحمولة تنزّل التانية. والعزل قطع الاتصال، والعنوان اتحجب لكل الشبكة.', en: 'The stop happened at the first chain, before the payload fetched its second stage. Isolation cut the connection, and the address was blocked estate-wide.' } });
        verdict = { ok: false, text: { ar: 'السلسلة اتقطعت في أولها: مفيش C2 ولا استمرارية.', en: 'The chain was cut at its start: no C2, no persistence.' } };
        state = [
          { k: 'rule', v: '7001 (office → script → network)' },
          { k: 'action', v: 'terminate + isolate' },
          { k: 'c2', v: 'blocked estate-wide' },
          { k: 'persistence', v: 'none created' }
        ];
        metrics = { procs: '1', net: '0', verdict: 'blocked' };
      } else {
        lines.push({ k: 'res', t: 'benign activity, no isolation' });
        verdict = { ok: false, text: { ar: 'سلوك عادي: مفيش تدخّل.', en: 'Normal behaviour: no intervention.' } };
        state = [{ k: 'action', v: 'none needed' }];
        metrics = { procs: '0', net: '0', verdict: 'benign' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 43 — سلسلة الفدية: من جهاز واحد لتشفير كل السيرفرات.
// الفكرة: الفدية مش خطوة واحدة، سلسلة: دخول، استكشاف، سرقة بيانات اعتماد، انتشار، ثم تشفير.
// كل حلقة في السلسلة قابلة للقطع — الدفاع بيقطعها في مكانها.
// الدفاع: أقل صلاحية + تقسيم + كشف سلوكي + نسخ احتياطي غير قابل للتغيير.
SEC.define({
  num: 43, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'سلسلة الفدية: خمس حلقات، وكل واحدة قابلة للقطع', en: 'The ransomware chain: five links, each one cuttable' },
  subtitle: { ar: 'من جهاز موظف لكل السيرفرات', en: 'from one laptop to every server' },
  card: {
    ar: 'دخول بمرسال تصيّد، استكشاف للشبكة، سرقة بيانات اعتماد، انتشار على السيرفرات، وبعدها التشفير. لو قطعت حلقة واحدة، السلسلة بتقف.',
    en: 'Entry through a phishing email, discovery of the network, credential theft, spread to the servers, then encryption. Cut one link and the chain stops.'
  },
  fact: {
    ar: 'المراحل الخمس: (1) تنفيذ أولي، (2) استكشاف ومحاولة تصعيد، (3) سرقة بيانات اعتماد من الذاكرة، (4) حركة جانبية بحساب إداري، (5) تشفير وابتزاز. الهجمات المنشورة بتقف عند أي حلقة لو فيه كشف سلوكي، لأن التشفير الجماعي نمط واضح: كتابة ملفات كثيرة بامتدادات جديدة في وقت قصير.',
    en: 'The five stages: initial execution, discovery and escalation, credential theft from memory, lateral movement with an admin account, then encryption and extortion. Published attacks stall at any link when behavioural detection exists, because mass encryption is a loud pattern: many files written with new extensions in a short window.'
  },
  tryThis: {
    ar: 'شغّل السلسلة وشوفها بتمشي لكل مرحلة. بعدها فعّل الدفاع: الكشف السلوكي بيقطع عند التشفير، والنسخ الاحتياطي غير القابل للتغيير بيلغي الابتزاز.',
    en: 'Run the chain and watch it advance through each stage. Then switch the defence on: behavioural detection cuts it at encryption, and immutable backups remove the leverage.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ما تحاولش تمنع الخطوة الأخيرة بس. <b>أقل صلاحية</b> بتمنع الحركة، و<b>كشف السلوك</b> بيمنع التشفير، و<b>نسخ غير قابل للتغيير</b> بيلغي الابتزاز حتى لو التشفير حصل.',
    en: '<b>Takeaway:</b> do not defend only the last step. <b>Least privilege</b> stops the movement, <b>behavioural detection</b> stops the encryption, and <b>immutable backups</b> remove the leverage even if encryption happens.'
  },
  source: { label: 'MITRE ATT&CK T1486 — Data Encrypted for Impact', url: 'https://attack.mitre.org/techniques/T1486/' },
  mitre: 'T1486',
  target: {
    name: { ar: 'مستشفى — سيرفر الملفات', en: 'A hospital — file server' },
    url: 'smb://files01.med.example',
    stack: { ar: 'شبكة مسطّحة، حسابات إدارة مشتركة، EDR بلا قواعد سلوكية', en: 'flat network, shared admin accounts, EDR without behavioural rules' },
    holds: { ar: 'ملفات المرضى والصور الطبية وأنظمة العمل', en: 'patient files, medical images and line-of-business systems' }
  },
  control: {
    name: { ar: 'كشف سلوكي + أقل صلاحية + نسخ غير قابل للتغيير', en: 'Behavioural detection + least privilege + immutable backups' },
    layer: { ar: 'طبقة الجهاز والنسخ', en: 'the endpoint and backup layer' },
    how: {
      ar: 'EDR بيرصد نمط التشفير (عدد ملفات معدّل في دقيقة + امتدادات جديدة + حذف ظلال) ويوقف العملية. الحسابات الإدارية مش مشتركة ومقسّمة طبقيًا. والنسخ الاحتياطي بنسخة غير قابلة للتغيير (object lock) لـ30 يوم.',
      en: 'EDR watches the encryption pattern (files modified per minute, new extensions, shadow deletion) and kills the process. Admin accounts are not shared and are tiered. Backups carry a 30-day immutable copy under object lock.'
    }
  },
  choice: {
    label: { ar: 'أوقف السلسلة عند', en: 'stop the chain at' },
    options: [
      { label: { ar: 'المرحلة 1: التنفيذ', en: 'stage 1: execution' }, value: 's1' },
      { label: { ar: 'المرحلة 3: سرقة الاعتماد', en: 'stage 3: credential theft' }, value: 's3' },
      { label: { ar: 'المرحلة 5: التشفير', en: 'stage 5: encryption' }, value: 's5' }
    ]
  },
  metrics: [
    { key: 'stage', label: { ar: 'وصل لمرحلة', en: 'reached stage' } },
    { key: 'files', label: { ar: 'ملفات مشفّرة', en: 'files encrypted' } },
    { key: 'state', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var stop = p.choice || 's5';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'log', t: 'chain  1/5 execution  ·  m.salem opens "Invoice.docm" → powershell beacon' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'chain  2/5 discovery  ·  net view, whoami /priv, nltest /dclist' });
      lines.push({ k: 'log', t: 'chain  3/5 credential access  ·  lsass read → 6 domain admin hashes' });
      lines.push({ k: 'log', t: 'chain  4/5 lateral movement  ·  psexec to files01, db01, backup01 (same admin account)' });
      lines.push({ k: 'log', t: 'chain  5/5 impact  ·  vssadmin delete shadows /all  ·  encrypting 412,000 files' });
      lines.push({ k: 'res', t: 'note_ransom.txt on every share  ·  3 days, 40 BTC  ·  backups on backup01 also encrypted' });
      lines.push({ k: 'note', t: { ar: 'كل حلقة استخدمت صلاحية موجودة أصلًا. مفيش ثغرة خارقة: حساب إداري مشترك وشبكة مسطّحة ونسخ على نفس الشبكة.', en: 'Every link used privileges that already existed. No exotic exploit: a shared admin account, a flat network and backups on the same network.' } });
      verdict = { ok: true, text: { ar: 'السلسلة كملت: 412,000 ملف مشفّر، والنسخ الاحتياطي نفسه مشفّر.', en: 'The chain completed: 412,000 files encrypted, and the backups were encrypted too.' } };
      state = [
        { k: 'stage_reached', v: '5 / 5 (impact)' },
        { k: 'files_encrypted', v: '412,000' },
        { k: 'backups', v: 'on backup01 — also encrypted' },
        { k: 'recovery', v: 'pay or lose the data' },
        { k: 'detection', v: 'none (no behavioural rules)' }
      ];
      metrics = { stage: '5/5', files: '412,000', state: 'encrypted' };
    } else {
      if (stop === 's1') {
        lines.push({ k: 'log', t: 'edr    WINWORD.EXE → powershell.exe (in-memory)  ·  rule 7001 blocks the chain' });
        lines.push({ k: 'res', t: 'process terminated at stage 1 · host isolated · no further stages' });
        verdict = { ok: false, text: { ar: 'اتوقفت عند المرحلة 1: الكشف السلوكي منع أول تنفيذ.', en: 'Stopped at stage 1: behavioural detection blocked the first execution.' } };
        state = [{ k: 'stage_reached', v: '1 / 5' }, { k: 'files_encrypted', v: '0' }, { k: 'host', v: 'isolated' }];
        metrics = { stage: '1/5', files: '0', state: 'stopped' };
      } else if (stop === 's3') {
        lines.push({ k: 'log', t: 'edr    lsass access from a non-system process → rule 7012 blocks + alerts' });
        lines.push({ k: 'log', t: 'policy admin accounts are not shared; tier-0 admin cannot log on to workstations' });
        lines.push({ k: 'res', t: 'no credential theft · lateral movement impossible (no shared admin, segmented)' });
        verdict = { ok: false, text: { ar: 'اتوقفت عند المرحلة 3: مفيش بيانات اعتماد تتسرق، فمفيش حركة جانبية.', en: 'Stopped at stage 3: no credentials to steal, so no lateral movement.' } };
        state = [{ k: 'stage_reached', v: '3 / 5' }, { k: 'files_encrypted', v: '0' }, { k: 'creds_stolen', v: '0' }];
        metrics = { stage: '3/5', files: '0', state: 'stopped' };
      } else {
        lines.push({ k: 'log', t: 'edr    rule 7040: >500 file writes/min with new extensions + shadow deletion → process killed' });
        lines.push({ k: 'log', t: 'backup object lock: 30-day immutable copy on a separate account, not reachable from the domain' });
        lines.push({ k: 'res', t: 'encryption halted at 1,204 files · restore from the immutable copy in 4 h' });
        verdict = { ok: false, text: { ar: 'التشفير اتوقف عند 1,204 ملف، والنسخة غير القابلة للتغيير رجّعت البيانات — الابتزاز بقى بلا قيمة.', en: 'Encryption halted at 1,204 files, and the immutable copy restored the data, leaving the extortion with no leverage.' } };
        state = [
          { k: 'stage_reached', v: '5 / 5 (halted early)' },
          { k: 'files_encrypted', v: '1,204 of 412,000' },
          { k: 'restore', v: 'immutable copy, 4 h' },
          { k: 'payment', v: 'not required' }
        ];
        metrics = { stage: '5/5', files: '1,204', state: 'recovered' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

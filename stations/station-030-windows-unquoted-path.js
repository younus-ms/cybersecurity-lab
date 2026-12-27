// المحطة 30 — تصعيد على ويندوز: مسار خدمة بدون علامات تنصيص.
// الفكرة: مسار الخدمة مكتوب بدون "…"، فويندوز بيجرّب C:\Program.exe الأول.
// لو كتبت ملفًا هناك، الخدمة بتشغّله بصلاحية SYSTEM عند أول تشغيل.
// الدفاع: علامات تنصيص حول المسار + صلاحيات كتابة مقفولة + حساب خدمة محدود.
SEC.define({
  num: 30, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'خدمة ويندوز: مسار بدون تنصيص بيشغّل ملفك كـSYSTEM', en: 'A Windows service: an unquoted path runs your file as SYSTEM' },
  subtitle: { ar: 'C:\\Program.exe', en: 'C:\\Program.exe' },
  card: {
    ar: 'مسار الخدمة «C:\\Program Files\\Noor\\Backup Agent\\agent.exe» بدون تنصيص. ويندوز بيجرّب كل مسافة كأنها نهاية المسار — فأول ملف في السلسلة بيتنفّذ بصلاحية SYSTEM.',
    en: 'The service path "C:\\Program Files\\Noor\\Backup Agent\\agent.exe" is unquoted. Windows tries each space as a possible end of the path, so the first file in the chain runs as SYSTEM.'
  },
  fact: {
    ar: 'ويندوز بيحاول بالترتيب: <code>C:\\Program.exe</code> ثم <code>C:\\Program Files\\Noor\\Backup.exe</code> ثم <code>…\\Backup Agent\\agent.exe</code>. أي ملف تقدر تكتبه في أول مكان من السلسلة بيتنفّذ بصلاحية الحساب اللي الخدمة شغالة بيه — وغالبًا SYSTEM. الكشف: مراجعة مسارات الخدمات، والتصحيح: علامات تنصيص.',
    en: 'Windows tries in order: <code>C:\\Program.exe</code>, then <code>C:\\Program Files\\Noor\\Backup.exe</code>, then the real binary. Any file you can write at the first writable point in that chain runs with the service account, usually SYSTEM. Detection is a review of service paths; the fix is quotes.'
  },
  tryThis: {
    ar: 'شغّل الهجوم: الملف اتحط في المسار، والخدمة شغّلته بصلاحية SYSTEM. بعدها فعّل الدفاع: المسار بقى بين علامات تنصيص، ومجلداته مقفولة على SYSTEM فقط.',
    en: 'Run the attack: the file lands in the path and the service runs it as SYSTEM. Then switch the defence on: the path is quoted and its folders are writable only by SYSTEM.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> خطأ إملائي في مسار خدمة = تصعيد كامل. <b>علّم المسار بتنصيص</b>، واقفل صلاحيات الكتابة على مجلدات الخدمة، وشغّل الخدمة بحساب محدود مش SYSTEM.',
    en: '<b>Takeaway:</b> a missing pair of quotes in a service path is full escalation. <b>Quote the path</b>, lock write access on service folders, and run the service under a limited account rather than SYSTEM.'
  },
  source: { label: 'MITRE ATT&CK T1574.009 — Hijack Execution Flow: Path Interception by Unquoted Path', url: 'https://attack.mitre.org/techniques/T1574/009/' },
  mitre: 'T1574.009',
  target: {
    name: { ar: 'سيرفر النسخ الاحتياطي — خدمة Noor Backup', en: 'Backup server — the Noor Backup service' },
    url: 'sc://bk01/NoorBackupAgent',
    stack: { ar: 'خدمة بتشتغل كـSYSTEM، مسارها بدون تنصيص، ومجلد Noor قابل للكتابة للمستخدمين', en: 'service running as SYSTEM, unquoted path, the Noor folder writable by users' },
    holds: { ar: 'صلاحية SYSTEM على سيرفر النسخ الاحتياطي وكل ما يوصل له', en: 'SYSTEM on the backup server and everything it can reach' }
  },
  control: {
    name: { ar: 'تنصيص المسار + صلاحيات مقفولة', en: 'Quoted path + locked-down ACLs' },
    layer: { ar: 'إعداد الخدمة وصلاحيات الملفات', en: 'service configuration and file permissions' },
    how: {
      ar: 'المسار بقى <code>"C:\\Program Files\\Noor\\Backup Agent\\agent.exe"</code>، ومجلدات الخدمة مالكها SYSTEM والكتابة فيها لـSYSTEM والمسؤولين فقط، والخدمة شغالة بحساب خدمة محدود بدل SYSTEM.',
      en: 'The path becomes <code>"C:\\Program Files\\Noor\\Backup Agent\\agent.exe"</code>, the service folders are owned by SYSTEM with write access only for SYSTEM and administrators, and the service runs under a limited service account instead of SYSTEM.'
    }
  },
  payload: {
    label: { ar: 'الملف اللي هتحاول تحطه', en: 'the file you try to place' },
    value: 'C:\\Program Files\\Noor\\Backup.exe',
    presets: [
      { label: { ar: 'أول مسافة قابلة للكتابة', en: 'first writable space' }, value: 'C:\\Program Files\\Noor\\Backup.exe' },
      { label: { ar: 'أول المسار', en: 'the very start' }, value: 'C:\\Program.exe' },
      { label: { ar: 'ملف عادي', en: 'an ordinary file' }, value: 'C:\\Temp\\notes.txt' }
    ]
  },
  metrics: [
    { key: 'writable', label: { ar: 'المسار قابل للكتابة', en: 'path writable' } },
    { key: 'as', label: { ar: 'الصلاحية', en: 'runs as' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'outcome' } }
  ],
  run: function (p) {
    var path = (p.payload || '').trim();
    // ملاحظة: الشرطة العكسية في تعبير نمطي محتاجة هروب مضاعف، والمسار نفسه بيوصل بشرطة واحدة،
    // فبنستخدم نقطة (أي محرف) بدل الشرطة لتجنّب الإفراط في الهروب.
    var inChain = /Program Files.Noor.Backup\.exe$/i.test(path) || /^C:.Program\.exe$/i.test(path);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'sc qc NoorBackupAgent  →  BINARY_PATH_NAME : ' + (p.defended ? '"C:\\Program Files\\Noor\\Backup Agent\\agent.exe"' : 'C:\\Program Files\\Noor\\Backup Agent\\agent.exe') });
    lines.push({ k: 'req', t: 'copy payload.exe "' + path + '"' });

    if (!p.defended) {
      if (inChain) {
        lines.push({ k: 'log', t: 'acl   "C:\\Program Files\\Noor" → BUILTIN\\Users:(M)  ← write allowed' });
        lines.push({ k: 'log', t: 'svc   start NoorBackupAgent → CreateProcessW("C:\\Program Files\\Noor\\Backup.exe")' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  SERVICE_START_PENDING → RUNNING' });
        lines.push({ k: 'log', t: 'proc  Backup.exe running as NT AUTHORITY\\SYSTEM (pid 4312)' });
        lines.push({ k: 'note', t: { ar: 'الخدمة نفسها هي اللي شغّلت الملف، وبصلاحيتها. مفيش استغلال ثغرة — استغلال إعداد.', en: 'The service itself launched the file, with its own privileges. No vulnerability was exploited; a configuration was.' } });
        verdict = { ok: true, text: { ar: 'ملفك اشتغل بصلاحية SYSTEM على سيرفر النسخ الاحتياطي.', en: 'Your file ran as SYSTEM on the backup server.' } };
        state = [
          { k: 'service', v: 'NoorBackupAgent (SYSTEM)' },
          { k: 'unquoted_path', v: 'C:\\Program Files\\Noor\\Backup Agent\\agent.exe' },
          { k: 'intercept', v: 'C:\\Program Files\\Noor\\Backup.exe' },
          { k: 'acl', v: 'Users: Modify on C:\\Program Files\\Noor' },
          { k: 'ran_as', v: 'NT AUTHORITY\\SYSTEM' }
        ];
        metrics = { writable: '✔', as: 'SYSTEM', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 403 Forbidden  ·  access denied' });
        lines.push({ k: 'note', t: { ar: 'المسار ده مش في سلسلة البحث، أو مفيش صلاحية كتابة. جرّب «أول مسافة قابلة للكتابة».', en: 'This path is not in the search chain, or you cannot write there. Try "first writable space".' } });
        verdict = { ok: false, text: { ar: 'الملف ما اتحطش: المسار مش قابل للكتابة أو مش في السلسلة.', en: 'The file was not placed: the path is not writable or not in the chain.' } };
        state = [{ k: 'attempted', v: path }, { k: 'result', v: 'access denied' }];
        metrics = { writable: '—', as: '—', code: '403' };
      }
    } else {
      lines.push({ k: 'log', t: 'sc qc NoorBackupAgent  →  BINARY_PATH_NAME : "C:\\Program Files\\Noor\\Backup Agent\\agent.exe"  ← quoted' });
      lines.push({ k: 'log', t: 'acl   C:\\Program Files\\Noor → SYSTEM:(F) Administrators:(F) Users:(RX)  ← no write' });
      if (inChain) {
        lines.push({ k: 'res', t: 'HTTP/1.1 403 Forbidden  ·  access denied' });
        lines.push({ k: 'log', t: 'svc   CreateProcessW resolves the quoted path directly; no space-splitting search' });
        lines.push({ k: 'note', t: { ar: 'علامات التنصيص شالت البحث بالسلسلة، والصلاحيات منعت الكتابة أصلًا. طبقتين، وأي واحدة كفاية.', en: 'The quotes removed the chain search and the permissions blocked writing in the first place. Two layers, either one sufficient.' } });
        verdict = { ok: false, text: { ar: 'مفيش اعتراض للمسار: المسار منصّص والمجلد مقفول.', en: 'No path interception: the path is quoted and the folder is closed.' } };
        state = [
          { k: 'path', v: '"C:\\Program Files\\Noor\\Backup Agent\\agent.exe"' },
          { k: 'acl', v: 'Users: Read & execute only' },
          { k: 'service_account', v: 'NT SERVICE\\NoorBackup (limited)' },
          { k: 'result', v: 'no write, no interception' }
        ];
        metrics = { writable: '✘', as: '—', code: '403' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  file written to a normal folder (no service impact)' });
        verdict = { ok: false, text: { ar: 'ملف عادي في مجلد عادي: مفيش أثر على الخدمة.', en: 'An ordinary file in an ordinary folder: no effect on the service.' } };
        state = [{ k: 'written', v: path }, { k: 'service_impact', v: 'none' }];
        metrics = { writable: '✔', as: 'user', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

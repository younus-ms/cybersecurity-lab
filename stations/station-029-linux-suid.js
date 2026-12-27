// المحطة 29 — تصعيد على لينكس: ملف SUID بيرجّع صدفة بصلاحية root.
// الفكرة: SUID بيخلي الملف يتنفّذ بصلاحية مالكه (root). أداة عادية زي find بتنفّذ أوامر،
// فبتتحوّل لأداة تصعيد. الدفاع: قائمة SUID صغيرة ومُراقَبة، بدون أدوات قادرة على التنفيذ.
SEC.define({
  num: 29, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'تصعيد على لينكس: ملف SUID بيرجّع root', en: 'Linux escalation: one SUID binary hands back root' },
  subtitle: { ar: 'find بتنفّذ أوامر', en: 'find can run commands' },
  card: {
    ar: 'بعد دخولك بمستخدم خدمة الويب، تبحث عن ملفات SUID. تلاقي أدوات عادية زي find أو vim بصلاحية root — وكل واحدة فيهم بتنفّذ أوامر.',
    en: 'After landing as the web user, you look for SUID files. Ordinary tools such as find or vim sit there owned by root, and each of them can run commands.'
  },
  fact: {
    ar: 'SUID معناها إن الملف بيتنفّذ بصلاحية مالكه. <code>/usr/bin/find</code> فيها <code>-exec</code>، فـ<code>find . -exec /bin/sh -p \\; -quit</code> بيديك صدفة بصلاحية root. نفس الفكرة في <code>vim</code> و<code>nmap</code> و<code>python</code> لو كانوا SUID. والكشف: <code>find / -perm -4000</code> من جوه الجهاز نفسه.',
    en: 'SUID means the file runs with its owner\'s privileges. <code>/usr/bin/find</code> has <code>-exec</code>, so <code>find . -exec /bin/sh -p \\; -quit</code> hands you a root shell. The same applies to <code>vim</code>, <code>nmap</code> or <code>python</code> if they carry SUID. Discovery is one command from inside the host: <code>find / -perm -4000</code>.'
  },
  tryThis: {
    ar: 'شغّل الهجوم: البحث بيرجّع ملف SUID، والتنفيذ بيرجّع <code>uid=0</code>. بعدها فعّل الدفاع: قائمة SUID اتنضفت ومراقبة سلامة الملفات بقت بتنبّه على أي إضافة.',
    en: 'Run the attack: the search returns a SUID file and the execution returns <code>uid=0</code>. Then switch the defence on: the SUID list is cleaned and file-integrity monitoring alerts on any addition.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> كل ملف SUID هو باب محتمل. خلّي القائمة صغيرة ومقصودة، وامنع SUID على أي أداة بتنفّذ أوامر، و<b>راقب</b> أي إضافة بـauditd أو AIDE.',
    en: '<b>Takeaway:</b> every SUID binary is a possible door. Keep the list small and deliberate, forbid SUID on anything that can execute commands, and <b>monitor</b> additions with auditd or AIDE.'
  },
  source: { label: 'MITRE ATT&CK T1548.001 — Abuse Elevation Control Mechanism: Setuid and Setgid', url: 'https://attack.mitre.org/techniques/T1548/001/' },
  mitre: 'T1548.001',
  target: {
    name: { ar: 'خادم الويب — صدفة بمستخدم www-data', en: 'Web host — a shell as www-data' },
    url: 'ssh://web01:/var/www',
    stack: { ar: 'Ubuntu 24.04، حزمة أدوات مثبّتة يدويًا، SUID على find', en: 'Ubuntu 24.04, hand-installed tools, SUID left on find' },
    holds: { ar: 'صلاحية root على الخادم ومفاتيح SSH للسيرفرات التانية', en: 'root on the host and SSH keys to the other servers' }
  },
  control: {
    name: { ar: 'قائمة SUID نظيفة + مراقبة سلامة', en: 'A clean SUID list + integrity monitoring' },
    layer: { ar: 'طبقة نظام التشغيل', en: 'the operating system layer' },
    how: {
      ar: 'القائمة المسموحة صغيرة (مثلًا <code>sudo</code> و<code>passwd</code> و<code>mount</code>)، وأي أداة بتنفّذ أوامر بتتشال منها. وauditd بيسجّل أي تغيير في أعلام الملفات، وAIDE بيرصد الإضافات.',
      en: 'The allowlist stays small (say <code>sudo</code>, <code>passwd</code>, <code>mount</code>) and anything that can execute commands is removed. auditd records changes to file flags and AIDE catches additions.'
    }
  },
  payload: {
    label: { ar: 'الأمر بعد الدخول', en: 'the command after landing' },
    value: 'find / -perm -4000 -type f 2>/dev/null',
    presets: [
      { label: { ar: 'البحث عن SUID', en: 'find SUID' }, value: 'find / -perm -4000 -type f 2>/dev/null' },
      { label: { ar: 'تنفيذ عبر find', en: 'run through find' }, value: 'find . -exec /bin/sh -p \\; -quit' },
      { label: { ar: 'أمر عادي', en: 'an ordinary command' }, value: 'ls -la /var/www' }
    ]
  },
  metrics: [
    { key: 'suid', label: { ar: 'ملفات SUID', en: 'SUID files' } },
    { key: 'uid', label: { ar: 'الصلاحية', en: 'uid' } },
    { key: 'alert', label: { ar: 'تنبيه', en: 'alert' } }
  ],
  run: function (p) {
    var cmd = (p.payload || '').trim();
    var search = /perm\s+-4000/.test(cmd);
    var exec = /-exec/.test(cmd);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'sh$ ' + cmd + '   (as www-data, uid 33)' });

    if (!p.defended) {
      if (search) {
        lines.push({ k: 'res', t: '/usr/bin/find  /usr/bin/vim.basic  /usr/bin/python3.12  /usr/bin/sudo  /usr/bin/passwd' });
        lines.push({ k: 'log', t: 'enum  three of these can execute commands: find (-exec), vim (:!), python (-c)' });
        lines.push({ k: 'note', t: { ar: 'الأدوات دي عادية تمامًا في التثبيت الافتراضي؛ الخطر إن حد ساب عليها SUID. أي واحدة فيهم بقت طريق لـroot.', en: 'These tools are entirely ordinary in a default install; the danger is SUID left on them. Any one of them is now a route to root.' } });
        verdict = { ok: true, text: { ar: '3 أدوات بصلاحية root قادرة على تنفيذ أوامر.', en: 'Three root-owned tools that can execute commands.' } };
        state = [
          { k: 'suid_found', v: '5 binaries' },
          { k: 'dangerous', v: 'find, vim.basic, python3.12' },
          { k: 'next', v: 'find . -exec /bin/sh -p \\; -quit' }
        ];
        metrics = { suid: '5', uid: '33', alert: '0' };
      } else if (exec) {
        lines.push({ k: 'res', t: '# uid=0(root) gid=0(root) groups=0(root)' });
        lines.push({ k: 'log', t: 'proc  /usr/bin/find ran /bin/sh with euid 0 (SUID bit)' });
        lines.push({ k: 'note', t: { ar: 'الصدفة خرجت بصلاحية root من غير أي استغلال معقّد: أداة موجودة أصلًا على الجهاز.', en: 'A root shell came out with no elaborate exploit: a tool already on the box did it.' } });
        verdict = { ok: true, text: { ar: 'تصعيد كامل إلى root عبر find.', en: 'Full escalation to root through find.' } };
        state = [
          { k: 'binary', v: '/usr/bin/find (SUID root)' },
          { k: 'argv', v: 'find . -exec /bin/sh -p ; -quit' },
          { k: 'euid', v: '0 (root)' },
          { k: 'impact', v: 'read /root/.ssh/id_rsa → other hosts' }
        ];
        metrics = { suid: '5', uid: '0', alert: '0' };
      } else {
        lines.push({ k: 'res', t: 'total 48  drwxr-xr-x 4 www-data www-data 4096 …' });
        verdict = { ok: false, text: { ar: 'أمر عادي: مفيش تصعيد.', en: 'An ordinary command: no escalation.' } };
        state = [{ k: 'uid', v: '33 (www-data)' }];
        metrics = { suid: '5', uid: '33', alert: '0' };
      }
    } else {
      lines.push({ k: 'log', t: 'integrity  SUID allowlist: sudo, passwd, mount, su, umount  → find/vim/python NOT setuid' });
      if (search || exec) {
        lines.push({ k: 'res', t: '/usr/bin/sudo  /usr/bin/passwd  /usr/bin/mount  /usr/bin/su  /usr/bin/umount' });
        lines.push({ k: 'log', t: 'auditd  rule -a always,exit -F arch=b64 -S chmod -F a1&04000 → event on any SUID grant' });
        lines.push({ k: 'note', t: { ar: 'مفيش أداة بتنفّذ أوامر عليها SUID. والقائمة مُراقَبة، فأي إضافة بتبقى حدثًا في السجل مش مفاجأة.', en: 'No command-capable tool carries SUID, and the list is watched, so an addition is a logged event rather than a surprise.' } });
        verdict = { ok: false, text: { ar: 'مفيش طريق تصعيد: القائمة نظيفة ومراقبة.', en: 'No escalation path: the list is clean and monitored.' } };
        state = [
          { k: 'suid_allowlist', v: 'sudo, passwd, mount, su, umount' },
          { k: 'find_setuid', v: 'no' },
          { k: 'monitoring', v: 'auditd chmod + AIDE daily' },
          { k: 'result', v: 'uid stays 33' }
        ];
        metrics = { suid: '5', uid: '33', alert: 'on change' };
      } else {
        lines.push({ k: 'res', t: 'total 48  drwxr-xr-x 4 www-data www-data 4096 …' });
        verdict = { ok: false, text: { ar: 'أمر عادي: مفيش تصعيد.', en: 'An ordinary command: no escalation.' } };
        state = [{ k: 'uid', v: '33' }];
        metrics = { suid: '5', uid: '33', alert: 'on change' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

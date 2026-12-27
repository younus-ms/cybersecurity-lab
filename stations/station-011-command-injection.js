// المحطة 11 — حقن الأوامر: من خانة «ping» إلى صدفة على الخادم.
// الفكرة: المدخل بيتحط جوه أمر بيتنفّذ في صدفة، فالفاصلة المنقوطة بتخليك تنفّذ أمر تاني.
// الدفاع: ما تبنيش أمر نصي أصلًا — استدعِ البرنامج بقائمة وسائط، مع تحقق صارم من المدخل.
SEC.define({
  num: 11, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'حقن الأوامر: خانة تشخيص تفتح صدفة', en: 'Command injection: a diagnostics box opens a shell' },
  subtitle: { ar: 'نقطة وفاصلة منقوطة', en: 'a semicolon is enough' },
  card: {
    ar: 'صفحة «اختبار الشبكة» بتحط العنوان اللي تكتبه جوه أمر ping وتنفّذه في صدفة. فاصلة منقوطة واحدة وبتنفّذ أمر تاني بصلاحية خادم الويب.',
    en: 'A "network test" page drops your address into a ping command and runs it in a shell. One semicolon and you run a second command as the web server user.'
  },
  fact: {
    ar: 'الكود: <code>exec("ping -c 1 " + host)</code>. الصدفة بتقرأ الأمر كله كسطر واحد، و<code>;</code> أو <code>&amp;&amp;</code> أو <code>|</code> بتفصل بين أمرين. النتيجة: الأمر التاني بيتنفّذ بنفس صلاحية العملية — وغالبًا دي صلاحية خدمة الويب مش مستخدم عادي.',
    en: 'The code is <code>exec("ping -c 1 " + host)</code>. The shell reads the whole thing as one line, and <code>;</code>, <code>&amp;&amp;</code> or <code>|</code> separate commands. The second command runs with the same privileges as the process, which is usually the web service account, not an ordinary user.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف <code>id</code> بيرجّع اسم المستخدم اللي الخادم شغّال بيه. بعدها فعّل الدفاع: الأمر بقى قائمة وسائط بدون صدفة، والمدخل بيترفض لو فيه أي حرف غير مسموح.',
    en: 'Run the payload and watch <code>id</code> return the account the server runs as. Then switch the defence on: the command becomes an argument list with no shell, and the input is refused if it holds any character outside the allowlist.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المفتاح مش «فلترة الرموز»، المفتاح إنك <b>ما تبنيش أمرًا نصيًا</b>: <code>execFile(\'ping\', [\'127.0.0.1\'])</code> مش بيعرف صدفة، فمفيش حاجة تتفسّر كأمر تاني.',
    en: '<b>Takeaway:</b> the fix is not "filter the characters", it is <b>never building a command string</b>: <code>execFile(\'ping\', [\'127.0.0.1\'])</code> knows no shell, so nothing can be read as a second command.'
  },
  source: { label: 'OWASP Cheat Sheet — OS Command Injection Defense', url: 'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html' },
  mitre: 'T1059.004',
  target: {
    name: { ar: 'متجر نور — صفحة اختبار الشبكة', en: 'Noor Shop — network test page' },
    url: 'https://shop.example/admin/diag',
    stack: { ar: 'Node 20، exec بدمج النص، الخدمة شغالة بمستخدم www-data', en: 'Node 20, exec with string concatenation, service runs as www-data' },
    holds: { ar: 'ملفات التطبيق ومفتاح قاعدة البيانات على نفس الخادم', en: 'app files and the database password on the same host' }
  },
  control: {
    name: { ar: 'استدعاء بدون صدفة + تحقق صارم', en: 'Shell-free execution + strict validation' },
    layer: { ar: 'طبقة الكود', en: 'the code layer' },
    how: {
      ar: '<code>execFile(\'ping\', [\'-c\',\'1\', host])</code> بيبعت الوسائط للبرنامج مباشرة بدون صدفة. وفوق كده المدخل لازم يطابق نمط عنوان IPv4 أو اسم نطاق، وأي حرف تاني = 400.',
      en: '<code>execFile(\'ping\', [\'-c\',\'1\', host])</code> hands arguments straight to the program with no shell. On top of that the input must match an IPv4 or hostname pattern; any other character is a 400.'
    }
  },
  payload: {
    label: { ar: 'العنوان اللي هتكتبه', en: 'the address you type' },
    value: '127.0.0.1; id',
    presets: [
      { label: { ar: 'فاصلة منقوطة + id', en: 'semicolon + id' }, value: '127.0.0.1; id' },
      { label: { ar: 'قراءة ملف', en: 'read a file' }, value: '127.0.0.1; cat /var/app/.env' },
      { label: { ar: 'عنوان سليم', en: 'a valid address' }, value: '127.0.0.1' }
    ]
  },
  metrics: [
    { key: 'cmds', label: { ar: 'أوامر اتنفّذت', en: 'commands run' } },
    { key: 'user', label: { ar: 'صلاحية التنفيذ', en: 'ran as' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var host = (p.payload || '').trim();
    var injected = /[;&|`$\n]/.test(host);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /admin/diag  Host: shop.example' });
    lines.push({ k: 'req', t: 'host=' + encodeURIComponent(host) });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'app  exec("ping -c 1 ' + host + '")  — /bin/sh -c' });
      if (injected) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: 'PING 127.0.0.1 (127.0.0.1) 56 bytes …' });
        lines.push({ k: 'res', t: 'uid=33(www-data) gid=33(www-data) groups=33(www-data)' });
        lines.push({ k: 'log', t: 'proc  sh -c ping -c 1 127.0.0.1; id  → exit 0' });
        lines.push({ k: 'note', t: { ar: 'الصدفة نفّذت أمرين: الأول ping والتاني id. مفيش أي فرق بينهم من ناحية الخادم.', en: 'The shell ran two commands: ping, then id. To the server there is no difference between them.' } });
        verdict = { ok: true, text: { ar: 'الأمر التاني اتنفّذ بصلاحية خدمة الويب: www-data.', en: 'The second command ran as the web service account: www-data.' } };
        state = [
          { k: 'command', v: 'ping -c 1 127.0.0.1; id' },
          { k: 'shell', v: '/bin/sh -c (inherited)' },
          { k: 'user', v: 'www-data (uid 33)' },
          { k: 'follow_up', v: 'cat /var/app/.env → DB_PASSWORD=…' }
        ];
        metrics = { cmds: '2', user: 'www-data', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  1 packets transmitted, 1 received' });
        lines.push({ k: 'note', t: { ar: 'ده الاستخدام الطبيعي: أمر واحد. الحقن بيبدأ لما تضيف فاصل.', en: 'This is the intended use: one command. Injection starts when you add a separator.' } });
        verdict = { ok: false, text: { ar: 'عنوان سليم: أمر واحد فقط.', en: 'A valid address: one command only.' } };
        state = [{ k: 'command', v: 'ping -c 1 127.0.0.1' }];
        metrics = { cmds: '1', user: 'www-data', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'app  execFile("ping", ["-c","1", host])  — no shell' });
      if (injected) {
        lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"invalid_host"}' });
        lines.push({ k: 'log', t: 'app.warn rejected input=' + JSON.stringify(host).slice(0, 48) + ' reason=charset' });
        lines.push({ k: 'note', t: { ar: 'مفيش صدفة تقرأ الفاصلة، والتحقق رفض المدخل قبل التنفيذ. طبقتين مستقلتين.', en: 'There is no shell to read the semicolon, and validation refused the input before execution. Two independent layers.' } });
        verdict = { ok: false, text: { ar: 'الطلب اترفض 400 قبل أي تنفيذ: مفيش صدفة ومفيش حرف غير مسموح.', en: 'Refused with 400 before any execution: no shell, and no character outside the allowlist.' } };
        state = [
          { k: 'argv', v: '["ping","-c","1","127.0.0.1; id"]' },
          { k: 'shell', v: 'none (execFile)' },
          { k: 'validation', v: '^[0-9a-zA-Z.\\-]{1,253}$ → FAILED' },
          { k: 'response', v: '400 invalid_host' }
        ];
        metrics = { cmds: '0', user: '—', code: '400' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  1 packets transmitted, 1 received' });
        verdict = { ok: false, text: { ar: 'عنوان سليم: نفس النتيجة، وبدون صدفة.', en: 'A valid address: same result, without a shell.' } };
        state = [{ k: 'argv', v: '["ping","-c","1","127.0.0.1"]' }, { k: 'shell', v: 'none' }];
        metrics = { cmds: '1', user: 'www-data', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 39 — بروتوكولات مكشوفة: قراءة كلمة السر من الهواء.
// الفكرة: FTP وTelnet وHTTP بلا تشفير. أي وسيط في المسار بيقرا كل حاجة.
// الدفاع: استبدالها بـSFTP وSSH وHTTPS، ومنعها من الخروج أصلًا.
SEC.define({
  num: 39, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'FTP وTelnet: كلمة السر ماشية في الهوا', en: 'FTP and Telnet: the password travels in the clear' },
  subtitle: { ar: 'مفيش تشفير، مفيش سر', en: 'no encryption, no secret' },
  card: {
    ar: 'موظف بيدخل سيرفر قديم بـTelnet، أو بيرفع ملف بـFTP. كل حرف ماشي في الشبكة مكشوف — اسم المستخدم، كلمة السر، والملف نفسه.',
    en: 'An admin signs in to an old server over Telnet or uploads a file over FTP. Every character crosses the network in the clear: username, password and the file itself.'
  },
  fact: {
    ar: 'في Telnet وFTP، أمر الدخول بيتكتب كنص صريح: <code>USER admin</code> ثم <code>PASS Summer2026!</code>. مفيش مصافحة تشفير، فأي وسيط — أو جهاز في نفس الشبكة المحلية بعد تسميم ARP — بيقراها. المشكلة مش في البروتوكول فقط، المشكلة إنه لسه شغّال في 2026.',
    en: 'In Telnet and FTP the login is written in plain text: <code>USER admin</code>, then <code>PASS Summer2026!</code>. There is no encryption handshake, so any intermediary, or any host on the same LAN after ARP poisoning, reads it. The problem is not only the protocol; it is that it is still running in 2026.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف الكلمة في صورة مقروءة. بعدها فعّل الدفاع: الخدمة القديمة مقفولة، والدخول بقى SSH، والرفع SFTP.',
    en: 'Run the attack and read the password in plain text. Then switch the defence on: the old service is closed, sign-in is SSH and uploads are SFTP.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> أي بروتوكول بيسأل عن كلمة سر بدون تشفير = تسريب مضمون. <b>SSH وSFTP وHTTPS</b>، ومنع الخروج على 21 و23 من الشبكة.',
    en: '<b>Takeaway:</b> any protocol that asks for a password without encryption is a guaranteed leak. <b>SSH, SFTP, HTTPS</b>, and block egress on 21 and 23.'
  },
  source: { label: 'MITRE ATT&CK T1040 — Network Sniffing', url: 'https://attack.mitre.org/techniques/T1040/' },
  mitre: 'T1040',
  target: {
    name: { ar: 'سيرفر قديم — إدارة عن بعد', en: 'Legacy server — remote administration' },
    url: 'telnet://legacy01:23',
    stack: { ar: 'Telnet وFTP مفعّلين، الشبكة مسطّحة', en: 'Telnet and FTP enabled on a flat network' },
    holds: { ar: 'حساب إداري على السيرفر وملفات العملاء', en: 'an admin account on the server and client files' }
  },
  control: {
    name: { ar: 'استبدال البروتوكول + منع الخروج', en: 'Replace the protocol + block egress' },
    layer: { ar: 'طبقة البروتوكول', en: 'the protocol layer' },
    how: {
      ar: 'Telnet اتقفل وSSH بمفاتيح فقط. FTP بقى SFTP على 22. وخرج الشبكة على 21 و23 ممنوع من الجدار الناري، فأي محاولة بتفشل بدل ما تتسرّب.',
      en: 'Telnet is disabled and SSH with keys replaces it. FTP becomes SFTP on 22. Egress on 21 and 23 is blocked at the firewall, so an attempt fails instead of leaking.'
    }
  },
  payload: {
    label: { ar: 'الجلسة', en: 'the session' },
    value: 'telnet legacy01 23',
    presets: [
      { label: { ar: 'Telnet', en: 'Telnet' }, value: 'telnet legacy01 23' },
      { label: { ar: 'FTP', en: 'FTP' }, value: 'ftp legacy01 21' },
      { label: { ar: 'SSH', en: 'SSH' }, value: 'ssh legacy01 22' }
    ]
  },
  metrics: [
    { key: 'plain', label: { ar: 'حروف مكشوفة', en: 'bytes in clear' } },
    { key: 'creds', label: { ar: 'كلمة سر ظهرت', en: 'password seen' } },
    { key: 'port', label: { ar: 'المنفذ', en: 'port' } }
  ],
  run: function (p) {
    var s = (p.payload || '').trim();
    var telnet = /^telnet/i.test(s), ftp = /^ftp/i.test(s), ssh = /^ssh/i.test(s);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: '$ ' + s });

    if (!p.defended) {
      if (telnet || ftp) {
        lines.push({ k: 'log', t: 'sniffer  0.0.0.0 promiscuous → captured ' + (telnet ? '23' : '21') + '/tcp session' });
        lines.push({ k: 'res', t: telnet ? 'USER admin\nPASS Summer2026!\nlogin: root' : 'USER deploy\nPASS D3ploy!2026\n230 Login successful' });
        lines.push({ k: 'log', t: 'sniffer  credentials in clear text  ·  ' + (ftp ? 'RETR client-export-2026.csv captured' : 'entire session replayable') });
        lines.push({ k: 'note', t: { ar: 'الأسطر دي هي اللي ماشية على الشبكة حرفيًا. أي وسيط أو جهاز في نفس الشبكة بيشوفها زي ما هي.', en: 'These lines are literally what crosses the network. Any intermediary or LAN host sees them exactly as they are.' } });
        verdict = { ok: true, text: { ar: 'اسم المستخدم وكلمة السر اتقروا من الشبكة بدون أي كسر.', en: 'Username and password were read off the network with no cracking at all.' } };
        state = [
          { k: 'protocol', v: telnet ? 'Telnet (23/tcp)' : 'FTP (21/tcp)' },
          { k: 'encryption', v: 'none' },
          { k: 'captured', v: 'credentials + session' + (ftp ? ' + file' : '') },
          { k: 'position', v: 'any host on the path' }
        ];
        metrics = { plain: telnet ? '412' : '1,204', creds: '✔', port: telnet ? '23' : '21' };
      } else {
        lines.push({ k: 'res', t: 'SSH-2.0-OpenSSH_9.6  ·  key exchange: curve25519-sha256  ·  cipher: aes256-gcm' });
        lines.push({ k: 'note', t: { ar: 'SSH مشفّر: الوسيط بيشوف عناوين وحجم فقط، مش محتوى ولا كلمة سر.', en: 'SSH is encrypted: an intermediary sees addresses and sizes, not content or passwords.' } });
        verdict = { ok: false, text: { ar: 'جلسة مشفّرة: مفيش محتوى مقروء.', en: 'An encrypted session: no readable content.' } };
        state = [{ k: 'protocol', v: 'SSH (22/tcp)' }, { k: 'encryption', v: 'aes256-gcm' }];
        metrics = { plain: '0', creds: '—', port: '22' };
      }
    } else {
      lines.push({ k: 'log', t: 'fw      egress tcp/21, tcp/23 → DENY  ·  inbound 23 closed on legacy01' });
      if (telnet || ftp) {
        lines.push({ k: 'res', t: 'connect  refused (no route to ' + (telnet ? '23' : '21') + '/tcp)' });
        lines.push({ k: 'log', t: 'app.warn legacy protocol attempt from 10.10.3.77 → blocked, ticket opened' });
        lines.push({ k: 'note', t: { ar: 'البروتوكول القديم مش موجود أصلًا على السيرفر، والخروج عليه ممنوع. مفيش جلسة تتسرّب.', en: 'The old protocol is not running on the server, and egress on it is blocked. There is no session to leak.' } });
        verdict = { ok: false, text: { ar: 'البروتوكول القديم مقفول: مفيش كلمة سر ماشية في الهوا.', en: 'The legacy protocol is closed: no password travelling in the clear.' } };
        state = [
          { k: 'telnet', v: 'disabled (service stopped)' },
          { k: 'ftp', v: 'replaced by SFTP on 22' },
          { k: 'egress', v: '21 and 23 denied at the firewall' },
          { k: 'ssh', v: 'keys only, password auth off' }
        ];
        metrics = { plain: '0', creds: '—', port: '—' };
      } else {
        lines.push({ k: 'res', t: 'SSH-2.0-OpenSSH_9.6  ·  publickey accepted' });
        verdict = { ok: false, text: { ar: 'SSH بمفاتيح: مسار الإدارة الصحيح.', en: 'Key-based SSH: the correct administration path.' } };
        state = [{ k: 'auth', v: 'publickey only' }];
        metrics = { plain: '0', creds: '—', port: '22' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

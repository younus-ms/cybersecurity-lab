// المحطة 34 — الشبكة المزيّفة (evil twin): نقطة وصول بتشبه شبكتك.
// الفكرة: نقطة وصول بنفس اسم الشبكة، وصفحة دخول بتشبه صفحة الشركة.
// الدفاع: 802.1X بمصادقة شهادة، والتحقق من شهادة الخادم، وWPA3.
SEC.define({
  num: 34, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'شبكة مزيّفة: نفس الاسم، صفحة دخول مختلفة', en: 'Evil twin: same name, a different login page' },
  subtitle: { ar: 'اسم الشبكة مش هوية', en: 'an SSID is not an identity' },
  card: {
    ar: 'نقطة وصول بنفس اسم شبكة الشركة، بإشارة أقوى. الأجهزة بتتصل بها تلقائيًا، وصفحة الدخول بتطلب اسم المستخدم وكلمة السر — وترسلهم للمهاجم.',
    en: 'An access point with the company SSID and a stronger signal. Devices join it automatically, and the login page asks for a username and password, which go to the attacker.'
  },
  fact: {
    ar: 'اسم الشبكة (SSID) مش موثّق: أي جهاز يقدر يعلن نفس الاسم. الأجهزة بتحفظ الشبكات وتتصل تلقائيًا، فالمستخدم ما بيعملش حاجة غلط. ولو الشبكة بتستخدم كلمة سر مشتركة، المهاجم يعرفها كمان. الدفاع: <b>802.1X</b> بمصادقة شهادة على الطرفين، والتحقق من شهادة الشبكة على الجهاز.',
    en: 'An SSID is not authenticated: any device can announce the same name. Devices remember networks and join automatically, so the user does nothing wrong. If the network uses a shared password, the attacker knows it too. The fix: <b>802.1X</b> with certificate-based mutual authentication, and certificate validation on the device.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف الجهاز بيتصل بالشبكة المزيّفة وكلمة السر بتوصل. بعدها فعّل الدفاع: الجهاز بيرفض الشبكة لأن شهادتها مش موقّعة من الـCA بتاع الشركة.',
    en: 'Run the attack and watch the device join the fake network and the password arrive. Then switch the defence on: the device refuses the network because its certificate is not signed by the company CA.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ما تتصلش بشبكة لمجرد إن اسمها صح. <b>802.1X</b> + <b>شهادة موقّعة</b> + <b>WPA3</b>، وإلغاء الاتصال التلقائي بالشبكات المحفوظة.',
    en: '<b>Takeaway:</b> never join a network just because the name matches. <b>802.1X</b>, a <b>signed certificate</b> and <b>WPA3</b>, with automatic joins to saved networks disabled.'
  },
  source: { label: 'MITRE ATT&CK T1557.004 — Evil Twin', url: 'https://attack.mitre.org/techniques/T1557/004/' },
  mitre: 'T1557.004',
  target: {
    name: { ar: 'شبكة الشركة اللاسلكية', en: 'Corporate wireless network' },
    url: 'ssid://CORP-WIFI',
    stack: { ar: 'WPA2 بكلمة سر مشتركة، أجهزة بتتصل تلقائيًا', en: 'WPA2 with a shared password, devices joining automatically' },
    holds: { ar: 'دخول الشبكة الداخلية وحساب الدومين', en: 'access to the internal network and domain accounts' }
  },
  control: {
    name: { ar: '802.1X بمصادقة شهادة + WPA3', en: '802.1X with certificate auth + WPA3' },
    layer: { ar: 'طبقة الوصول اللاسلكي', en: 'the wireless access layer' },
    how: {
      ar: 'الشبكة بتستخدم <b>EAP-TLS</b>: الجهاز بيثبت هويته بشهادة، والخادم كمان بشهادة موقّعة من CA الشركة. الجهاز المزوّد ما عندهوش شهادة صالحة، وصفحة الدخول المزيّفة ما بتتمشيش أصلًا.',
      en: 'The network uses <b>EAP-TLS</b>: the device proves itself with a certificate and the server does too, signed by the company CA. The rogue AP holds no valid certificate, and the fake login page never gets a chance.'
    }
  },
  payload: {
    label: { ar: 'الشبكة اللي الجهاز هيتصل بها', en: 'the network the device joins' },
    value: 'CORP-WIFI (00:11:22:33:44:55)',
    presets: [
      { label: { ar: 'شبكة مزيّفة', en: 'the fake network' }, value: 'CORP-WIFI (00:11:22:33:44:55)' },
      { label: { ar: 'الشبكة الحقيقية', en: 'the real network' }, value: 'CORP-WIFI (00:aa:bb:cc:dd:01)' }
    ]
  },
  metrics: [
    { key: 'joined', label: { ar: 'اتصل', en: 'joined' } },
    { key: 'creds', label: { ar: 'بيانات وصلت', en: 'credentials sent' } },
    { key: 'cert', label: { ar: 'شهادة الخادم', en: 'server cert' } }
  ],
  run: function (p) {
    var ssid = (p.payload || '').trim();
    var fake = /00:11:22:33:44:55/.test(ssid);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'device  scanning… found SSID "CORP-WIFI" (' + (ssid.match(/\(([^)]+)\)/) || [,'?'])[1] + ')  RSSI -38 dBm' });

    if (!p.defended) {
      if (fake) {
        lines.push({ k: 'log', t: 'ap  stronger signal than the real one → device joins automatically (saved profile)' });
        lines.push({ k: 'log', t: 'dhcp  gateway 192.168.4.1 (attacker), DNS 192.168.4.1' });
        lines.push({ k: 'res', t: 'portal  http://corp-login.example/  →  user=m.salem  pass=Winter2026!  domain=CORP' });
        lines.push({ k: 'log', t: 'attacker  credentials captured  ·  DNS answers rewritten to a look-alike intranet' });
        lines.push({ k: 'note', t: { ar: 'الجهاز اتصّل لوحده لأن الاسم محفوظ، والصفحة طلبت الدخول فالمستخدم كتبه. مفيش أي خطأ من المستخدم.', en: 'The device joined on its own because the name was saved, and the page asked for a login, so the user typed it. The user made no mistake.' } });
        verdict = { ok: true, text: { ar: 'بيانات الدومين وصلت للمهاجم، والشبكة الداخلية بقت مكشوفة.', en: 'Domain credentials reached the attacker, and the internal network is exposed.' } };
        state = [
          { k: 'bssid', v: '00:11:22:33:44:55 (attacker)' },
          { k: 'joined', v: 'automatic (saved profile)' },
          { k: 'captured', v: 'CORP\\m.salem + password' },
          { k: 'dns', v: 'rewritten to 192.168.4.1' }
        ];
        metrics = { joined: '✔', creds: '✔', cert: 'not checked' };
      } else {
        lines.push({ k: 'log', t: 'device  joined the real AP, no portal page' });
        verdict = { ok: false, text: { ar: 'الشبكة الحقيقية: مفيش اعتراض.', en: 'The real network: nothing intercepted.' } };
        state = [{ k: 'bssid', v: '00:aa:bb:cc:dd:01 (real)' }];
        metrics = { joined: '✔', creds: '—', cert: 'not checked' };
      }
    } else {
      lines.push({ k: 'log', t: 'supplicant  802.1X EAP-TLS: server certificate presented by the AP' });
      lines.push({ k: 'log', t: 'supplicant  issuer="CN=Rogue CA" ≠ pinned "CN=Corp Internal CA" → authentication aborted' });
      lines.push({ k: 'res', t: '802.1X authentication FAILED  ·  device does not join' });
      lines.push({ k: 'log', t: 'device  no portal page reached; saved-profile auto-join requires a valid certificate' });
      lines.push({ k: 'note', t: { ar: 'الجهاز ما اتصّلش أصلًا: الشهادة مش من CA الشركة. فمفيش صفحة دخول تتكتب فيها كلمة السر.', en: 'The device never joined: the certificate is not from the company CA, so there was no login page to type into.' } });
      verdict = { ok: false, text: { ar: 'الاتصال اترفض عند التحقق من الشهادة: مفيش بيانات اتسرّبت.', en: 'The join was refused at certificate validation: nothing leaked.' } };
      state = [
        { k: 'auth', v: '802.1X EAP-TLS (mutual)' },
        { k: 'server_cert', v: 'CN=Rogue CA → rejected' },
        { k: 'pinned_ca', v: 'CN=Corp Internal CA' },
        { k: 'creds_sent', v: 'none' }
      ];
      metrics = { joined: '✘', creds: '—', cert: '✘' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

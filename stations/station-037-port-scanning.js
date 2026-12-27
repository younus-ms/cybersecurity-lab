// المحطة 37 — استكشاف المنافذ: خريطة الخدمات المكشوفة.
// الفكرة: قبل أي هجوم، تعرف إيه اللي مفتوح. كل منفذ مفتوح على الإنترنت هو سطح هجوم.
// الدفاع: رفض افتراضي على الجدار الناري، وتعرّض محدود عبر VPN/بوابة، وتنظيف دوري.
SEC.define({
  num: 37, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'استكشاف المنافذ: خريطة سطح الهجوم', en: 'Port scanning: a map of the attack surface' },
  subtitle: { ar: 'إيه اللي مفتوح؟', en: 'what is open?' },
  card: {
    ar: 'مسح واحد بيرجّع كل الخدمات المكشوفة على الإنترنت: SSH قديم، قاعدة بيانات، لوحة إدارة. كل واحد منهم باب.',
    en: 'One scan returns every service exposed to the internet: an old SSH, a database, an admin panel. Each is a door.'
  },
  fact: {
    ar: 'المسح مش هجوم بحد ذاته، هو استطلاع. لكن النتيجة بتحدد كل الهجمات اللي بعده: نسخة SSH قديمة ليها ثغرة معروفة، قاعدة بيانات على 5432 مفتوحة للعالم، ولوحة إدارة على 8080 بدون MFA. قاعدة عملية: <b>لو مش محتاج إنه يكون مكشوف، اقفله</b>.',
    en: 'Scanning is not an attack; it is reconnaissance. But the result decides every attack after it: an old SSH with a known CVE, a database on 5432 open to the world, an admin panel on 8080 with no MFA. The working rule: <b>if it does not need to be exposed, close it</b>.'
  },
  tryThis: {
    ar: 'شغّل المسح وشوف الخدمات. بعدها فعّل الدفاع: رفض افتراضي على الحافة، والخدمات الإدارية بقت خلف بوابة VPN، والباقي مقفول.',
    en: 'Run the scan and read the services. Then switch the defence on: default deny at the edge, admin services behind a VPN gateway, and the rest closed.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> سطح الهجوم بيتقلّل بالتصميم. <b>رفض افتراضي</b>، وتعرّض عبر <b>بوابة واحدة</b>، ومراجعة دورية لكل منفذ مفتوح: مين محتاجه؟',
    en: '<b>Takeaway:</b> attack surface is reduced by design. A <b>default deny</b>, exposure through <b>one gateway</b>, and a periodic review of every open port: who needs it?'
  },
  source: { label: 'MITRE ATT&CK T1046 — Network Service Discovery', url: 'https://attack.mitre.org/techniques/T1046/' },
  mitre: 'T1046',
  target: {
    name: { ar: 'عنوان الشركة العام', en: 'The company public address' },
    url: 'tcp://203.0.113.10',
    stack: { ar: 'كل شيء مكشوف على الحافة، بدون تصفية', en: 'everything exposed at the edge, no filtering' },
    holds: { ar: 'خريطة كاملة للأنظمة الداخلية', en: 'a complete map of the internal systems' }
  },
  control: {
    name: { ar: 'رفض افتراضي + بوابة واحدة', en: 'Default deny + a single gateway' },
    layer: { ar: 'طبقة الحافة', en: 'the edge layer' },
    how: {
      ar: 'الحافة بتسمح بـ443 بس (وبوابة VPN على 443). كل منفذ إداري (22، 3389، 5432، 8080) مقفول من الإنترنت وبيوصل من جوّه بس، ومراجعة ربع سنوية لقائمة المنافذ.',
      en: 'The edge allows only 443 (and the VPN gateway on 443). Every admin port (22, 3389, 5432, 8080) is closed from the internet and reachable only inside, with a quarterly review of the open list.'
    }
  },
  payload: {
    label: { ar: 'نوع المسح', en: 'scan type' },
    value: 'nmap -sS -sV -p- 203.0.113.10',
    presets: [
      { label: { ar: 'مسح كامل', en: 'full scan' }, value: 'nmap -sS -sV -p- 203.0.113.10' },
      { label: { ar: 'منافذ شائعة', en: 'common ports' }, value: 'nmap -sS -F 203.0.113.10' },
      { label: { ar: 'منفذ واحد', en: 'one port' }, value: 'nmap -p 443 203.0.113.10' }
    ]
  },
  metrics: [
    { key: 'open', label: { ar: 'منافذ مفتوحة', en: 'open ports' } },
    { key: 'risky', label: { ar: 'منافذ خطرة', en: 'risky services' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var cmd = (p.payload || '').trim();
    var full = /-p-|-F/.test(cmd);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: '$ ' + cmd });

    if (!p.defended) {
      if (full) {
        lines.push({ k: 'res', t: 'PORT     STATE SERVICE  VERSION' });
        lines.push({ k: 'res', t: '22/tcp   open  ssh      OpenSSH 7.4 (protocol 2.0)' });
        lines.push({ k: 'res', t: '443/tcp  open  https    nginx 1.18' });
        lines.push({ k: 'res', t: '3389/tcp open  ms-wbt   RDP (no NLA)' });
        lines.push({ k: 'res', t: '5432/tcp open  postgres PostgreSQL 13.4' });
        lines.push({ k: 'res', t: '8080/tcp open  http     Jenkins 2.289' });
        lines.push({ k: 'note', t: { ar: 'المسح رجّع خمسة أبواب. Jenkins قديم وPostgreSQL مفتوح وRDP بدون NLA — كل واحدة فيهم مسار معروف للدخول.', en: 'The scan returned five doors. An old Jenkins, an open PostgreSQL and RDP without NLA are each a known way in.' } });
        verdict = { ok: true, text: { ar: '5 منافذ مفتوحة، 3 منها خطرة على الإنترنت.', en: 'Five open ports, three of them dangerous on the internet.' } };
        state = [
          { k: '22', v: 'OpenSSH 7.4 (2023 CVEs apply)' },
          { k: '443', v: 'nginx 1.18 (expected)' },
          { k: '3389', v: 'RDP, NLA off' },
          { k: '5432', v: 'PostgreSQL 13.4, world-reachable' },
          { k: '8080', v: 'Jenkins 2.289, admin panel' }
        ];
        metrics = { open: '5', risky: '3', code: 'open' };
      } else {
        lines.push({ k: 'res', t: '22/tcp open ssh  ·  443/tcp open https  ·  8080/tcp open http' });
        verdict = { ok: true, text: { ar: '3 منافذ على الأقل مفتوحة: سطح هجوم موجود.', en: 'At least three ports open: an attack surface exists.' } };
        state = [{ k: 'open', v: '22, 443, 8080' }];
        metrics = { open: '3', risky: '1', code: 'open' };
      }
    } else {
      lines.push({ k: 'res', t: 'PORT     STATE    SERVICE' });
      lines.push({ k: 'res', t: '443/tcp  open     https     (the only inbound rule)' });
      lines.push({ k: 'res', t: '22/tcp   filtered ssh' });
      lines.push({ k: 'res', t: '3389/tcp filtered ms-wbt' });
      lines.push({ k: 'res', t: '5432/tcp filtered postgres' });
      lines.push({ k: 'res', t: '8080/tcp filtered http' });
      lines.push({ k: 'log', t: 'edge  policy: default deny inbound; allow 443/tcp; admin access via VPN gateway only' });
      lines.push({ k: 'note', t: { ar: 'منفذ واحد ظاهر. الإدارة كلها خلف بوابة VPN، والمسح ما بيلاقيش حاجة يتعلّق بها.', en: 'One port visible. All administration sits behind the VPN gateway, and the scan finds nothing to hold on to.' } });
      verdict = { ok: false, text: { ar: 'سطح الهجوم منفذ واحد: مفيش خدمات إدارية مكشوفة.', en: 'One-port attack surface: no admin service exposed.' } };
      state = [
        { k: 'inbound_rules', v: '443/tcp only' },
        { k: 'admin_access', v: 'VPN gateway (443) + jump host' },
        { k: 'filtered', v: '22, 3389, 5432, 8080' },
        { k: 'review', v: 'quarterly port review' }
      ];
      metrics = { open: '1', risky: '0', code: 'filtered' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 31 — تسميم ARP: الاعتراض داخل الشبكة المحلية.
// الفكرة: ARP بلا مصادقة. أي جهاز يقدر يقول «أنا الراوتر» فيتحوّل الترافيك عليه.
// الدفاع: ARP ثابت أو فحص DAI على السويتش، وتقسيم الشبكة، وTLS إلزامي.
SEC.define({
  num: 31, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'تسميم ARP: تقعد في نص الشبكة', en: 'ARP poisoning: sitting in the middle of the LAN' },
  subtitle: { ar: 'أنا الراوتر', en: 'I am the router' },
  card: {
    ar: 'جهاز في نفس الشبكة يبعت ARP يقول فيه إنه الراوتر. الأجهزة بتصدّقه، وكل ترافيكها بيعدّي عليه — قراءة وتعديل.',
    en: 'A host on the same network sends ARP claiming to be the gateway. The other machines believe it and route through it, so it can read and change their traffic.'
  },
  fact: {
    ar: 'ARP مش بيتحقق من هوية المرسل: أي جهاز يقدر يبعت «192.168.1.1 عندي أنا». الأجهزة بتحدّث جدولها وتوجّه الترافيك للجهاز ده. النتيجة: اعتراض كامل داخل الشبكة المحلية — كلمات سر، جلسات، وملفات — من غير أي ثغرة في الخادم.',
    en: 'ARP authenticates nothing: any host can announce "192.168.1.1 is at my MAC". Peers update their tables and send traffic there. The result is full interception inside the LAN, covering passwords, sessions and files, with no vulnerability in any server.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف جدول ARP بيتغيّر والترافيك بيمر. بعدها فعّل الدفاع: ربط MAC/IP ثابت وفحص DAI على السويتش، فالتسميم بيترفض.',
    en: 'Run the attack and watch the ARP table change and traffic reroute. Then switch the defence on: static MAC/IP binding plus switch-level DAI, so the poisoning is refused.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الشبكة المحلية مش حدود ثقة. <b>ربط MAC/IP</b> و<b>DAI</b> على السويتش، و<b>TLS إلزامي</b> حتى جوّه، و<b>تقسيم</b> يخلّي الجهاز المخترق ما يشوفش غير شريحته.',
    en: '<b>Takeaway:</b> the LAN is not a trust boundary. <b>Static MAC/IP binding</b> and switch <b>DAI</b>, mandatory <b>TLS</b> even inside, and <b>segmentation</b> so a compromised host sees only its own segment.'
  },
  source: { label: 'MITRE ATT&CK T1557.002 — ARP Cache Poisoning', url: 'https://attack.mitre.org/techniques/T1557/002/' },
  mitre: 'T1557.002',
  target: {
    name: { ar: 'شبكة المكتب — جهاز محاسب', en: 'Office LAN — an accountant workstation' },
    url: 'lan://192.168.1.0/24',
    stack: { ar: 'سويتش بدون DAI، شبكة مسطّحة، بروتوكولات داخلية بلا تشفير', en: 'switch without DAI, flat network, unencrypted internal protocols' },
    holds: { ar: 'جلسات الموظفين ودخول أنظمة المحاسبة', en: 'staff sessions and accounting system logins' }
  },
  control: {
    name: { ar: 'ربط MAC/IP + DAI + تقسيم', en: 'MAC/IP binding + DAI + segmentation' },
    layer: { ar: 'طبقة السويتش والشبكة', en: 'switch and network layer' },
    how: {
      ar: 'السويتش بيفحص كل رسالة ARP مقابل جدول ربط ثابت (IP ↔ MAC ↔ منفذ)، فأي إعلان مخالف بيتمنع. والتقسيم بـVLAN بيمنع الجهاز المخترق من رؤية غير شريحته.',
      en: 'The switch checks every ARP packet against a static binding table (IP to MAC to port), so a conflicting announcement is dropped. VLAN segmentation stops a compromised host from seeing beyond its own segment.'
    }
  },
  payload: {
    label: { ar: 'الإعلان المزوّر', en: 'the forged announcement' },
    value: 'arp -i eth0 -S 192.168.1.1 -D 192.168.1.44',
    presets: [
      { label: { ar: 'تسميم الجهاز', en: 'poison one host' }, value: 'arp -i eth0 -S 192.168.1.1 -D 192.168.1.44' },
      { label: { ar: 'تسميم الشبكة', en: 'poison the subnet' }, value: 'ettercap -T -M arp:remote /192.168.1.0/24/ /192.168.1.1/' },
      { label: { ar: 'طلب عادي', en: 'an ordinary request' }, value: 'arping -c 1 192.168.1.1' }
    ]
  },
  metrics: [
    { key: 'victims', label: { ar: 'أجهزة معترضة', en: 'hosts intercepted' } },
    { key: 'flows', label: { ar: 'جلسات مرّت', en: 'sessions seen' } },
    { key: 'block', label: { ar: 'حجب DAI', en: 'DAI blocks' } }
  ],
  run: function (p) {
    var cmd = (p.payload || '').trim();
    var poison = /-S\s|ettercap/i.test(cmd);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: '$ ' + cmd });

    if (!p.defended) {
      if (poison) {
        lines.push({ k: 'log', t: 'arp  reply: 192.168.1.1 is-at 00:11:22:33:44:55 (attacker MAC)' });
        lines.push({ k: 'log', t: 'host 192.168.1.44  ARP cache updated: 192.168.1.1 → 00:11:22:33:44:55' });
        lines.push({ k: 'res', t: 'flow  HTTP POST /accounting/login  user=m.salem pass=****  (plaintext, intercepted)' });
        lines.push({ k: 'log', t: 'flow  SMB session token captured  ·  14 sessions in 6 minutes' });
        lines.push({ k: 'note', t: { ar: 'الترافيك كله عدّى على الجهاز المهاجم. الأجهزة ما شافتش أي خطأ: الراوتر الحقيقي شغال، بس محدش بيكلمه.', en: 'All the traffic went through the attacker. The hosts saw no error: the real gateway is fine, nobody is talking to it.' } });
        verdict = { ok: true, text: { ar: 'الاعتراض نجح: كلمة سر المحاسبة و14 جلسة في 6 دقائق.', en: 'Interception worked: the accounting password and fourteen sessions in six minutes.' } };
        state = [
          { k: 'arp_table', v: '192.168.1.1 → 00:11:22:33:44:55 (attacker)' },
          { k: 'victims', v: '192.168.1.44, .45, .51 (3 hosts)' },
          { k: 'captured', v: 'HTTP login (plaintext), SMB tokens, 14 sessions' },
          { k: 'detection', v: 'none (no DAI, no binding table)' }
        ];
        metrics = { victims: '3', flows: '14', block: '0' };
      } else {
        lines.push({ k: 'res', t: 'reply from 192.168.1.1: bytes=56 time=0.4 ms' });
        verdict = { ok: false, text: { ar: 'طلب ARP عادي: مفيش تسميم.', en: 'An ordinary ARP request: nothing poisoned.' } };
        state = [{ k: 'arp_table', v: 'unchanged' }];
        metrics = { victims: '0', flows: '0', block: '0' };
      }
    } else {
      lines.push({ k: 'log', t: 'switch  DAI: ARP from port Gi1/0/14 claims 192.168.1.1 but binding says port Gi1/0/1 → DROPPED' });
      lines.push({ k: 'log', t: 'switch  port Gi1/0/14 err-disabled after 5 violations' });
      lines.push({ k: 'res', t: 'flow  no reroute: hosts keep the real gateway MAC' });
      lines.push({ k: 'log', t: 'siem  rule 4021: ARP IP/MAC conflict on Gi1/0/14 → alert + port shutdown' });
      lines.push({ k: 'note', t: { ar: 'السويتش رفض الإعلان لأن الجدول الثابت بيقول مين صاحب العنوان. والمنفذ اتقفل، والمحاولة بقت إنذارًا.', en: 'The switch refused the announcement because the static table says who owns the address. The port was shut and the attempt became an alert.' } });
      verdict = { ok: false, text: { ar: 'التسميم اترفض على السويتش والمنفذ اتقفل: مفيش اعتراض.', en: 'The poisoning was refused at the switch and the port shut: no interception.' } };
      state = [
        { k: 'dai', v: 'enabled (IP/MAC/port binding)' },
        { k: 'binding', v: '192.168.1.1 ↔ 00:aa:bb:cc:dd:01 ↔ Gi1/0/1' },
        { k: 'violations', v: '5 → port err-disabled' },
        { k: 'segmentation', v: 'VLAN 10 (staff), VLAN 20 (servers), VLAN 30 (guest)' }
      ];
      metrics = { victims: '0', flows: '0', block: '5' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

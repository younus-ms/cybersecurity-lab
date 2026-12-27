// المحطة 73 — التقسية: الفرق بين «شغّال» و«آمن».
// الفكرة: كل خدمة افتراضية بتفتح بابًا. المحطة بتقارن ثلاثة أجهزة بنفس الوظيفة
// وثلاث حالات تقسية، وبتوضّح إزاي التقسية بتقلل مساحة الهجوم بلا تعطيل العمل.
SEC.define({
  num: 73, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'التقسية: الفرق بين شغّال وآمن', en: 'Hardening: the difference between working and safe' },
  subtitle: { ar: 'نفس الوظيفة، سطح هجوم أصغر', en: 'The same job, a smaller attack surface' },
  card: {
    ar: 'السيرفر بيفتح 14 منفذًا و5 خدمات مش مستخدمة، وفيه حساب مسؤول بكلمة سر قديمة. التقسية بتشيل الزيادة: الخدمات المش مستخدمة، والحسابات القديمة، والمنافذ المفتوحة بلا سبب.',
    en: 'The server listens on 14 ports with five unused services and an admin account with an old password. Hardening removes the excess: unused services, stale accounts and ports open for no reason.'
  },
  fact: {
    ar: 'التقسية بتبدأ من <b>خط أساس</b> معروف (CIS Benchmark مثلًا)، وبتقيس <b>الانحراف</b> عنه: خدمة اشتغلت، حساب اتضاف، منفذ اتفتح. والقاعدة: كل خدمة مش لازمة هي مساحة هجوم مجانية للمهاجم. لكن التقسية اللي بتوقف العمل مش تقسية، هي تعطيل.',
    en: 'Hardening starts from a known <b>baseline</b> (a CIS Benchmark, for example) and measures <b>drift</b> from it: a service started, an account added, a port opened. The rule: any service you do not need is free attack surface. But hardening that stops the work is not hardening, it is an outage.'
  },
  tryThis: {
    ar: 'قارن الحالات الثلاث وشوف سطح الهجوم بيصغر إزاي والعمل لسه شغّال. بعدها فعّل الدفاع: خط أساس وقياس انحراف آلي.',
    en: 'Compare the three states and watch the attack surface shrink while the work still runs. Then switch the defence on: a baseline with automated drift detection.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التقسية مش قائمة أوامر، هي <b>خط أساس + كشف انحراف</b>. الجهاز اللي بيفضل مطابق للخط الأساسي بيفضل أصغر سطح هجوم.',
    en: '<b>Takeaway:</b> hardening is not a list of commands, it is <b>a baseline plus drift detection</b>. A host that stays on baseline keeps the smaller attack surface.'
  },
  source: { label: 'CIS Benchmarks', url: 'https://www.cisecurity.org/cis-benchmarks' },
  mitre: 'T1133',
  target: {
    name: { ar: 'سيرفر تطبيق — خط الأساس', en: 'An application server — the baseline' },
    url: 'gov://host-app01/baseline',
    stack: { ar: 'تثبيت افتراضي بكل الخدمات', en: 'a default install with every service' },
    holds: { ar: 'سطح الهجوم المتاح للمهاجم', en: 'the attack surface available to an attacker' }
  },
  control: {
    name: { ar: 'خط أساس وقياس انحراف آلي', en: 'A baseline with automated drift detection' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'صورة خط أساس معتمدة (خدمات، حسابات، منافذ، إعدادات)، وفحص دوري بيقارن الحالة بيها، وأي انحراف بيفتح تذكرة، والتغيير المقصود بيتحدّث في الخط الأساسي بشكل موثّق.',
      en: 'An approved baseline image (services, accounts, ports, settings), a periodic scan comparing the host to it, a ticket for every drift, and intentional changes promoted into the baseline with a record.'
    }
  },
  payload: {
    label: { ar: 'حالة التقسية', en: 'hardening state' },
    value: 'تثبيت افتراضي',
    presets: [
      { label: { ar: 'تثبيت افتراضي', en: 'default install' }, value: 'تثبيت افتراضي' },
      { label: { ar: 'تقسية يدوية', en: 'manual hardening' }, value: 'تقسية يدوية' },
      { label: { ar: 'خط أساس وفحص', en: 'baseline + scanning' }, value: 'خط أساس وفحص' }
    ]
  },
  metrics: [
    { key: 'ports', label: { ar: 'منافذ', en: 'ports' } },
    { key: 'services', label: { ar: 'خدمات', en: 'services' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var def = /افتراضي/.test(t), manual = /يدوية/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'scan  host-app01  ·  mode: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (def) {
        lines.push({ k: 'log', t: 'ports open  21,22,23,25,80,111,139,443,445,3306,5432,6379,8080,9200' });
        lines.push({ k: 'log', t: 'services  telnet, ftp, redis without auth, elasticsearch without auth, print spooler' });
        lines.push({ k: 'log', t: 'accounts  admin (password from 2019), test, guest enabled' });
        lines.push({ k: 'res', t: 'attack surface: 14 ports, 9 services, 3 weak accounts' });
        verdict = { ok: true, text: { ar: 'تثبيت افتراضي: أربعتاشر منفذًا وتسع خدمات مش لازمة.', en: 'A default install: fourteen ports and nine unneeded services.' } };
        state = [{ k: 'open_ports', v: '14' }, { k: 'unneeded_services', v: '5' }, { k: 'weak_accounts', v: '3' }, { k: 'drift_detection', v: 'none' }];
        metrics = { ports: '14', services: '9', code: 'wide open' };
      } else {
        lines.push({ k: 'log', t: 'ports open  22,80,443  ·  telnet and ftp disabled by hand' });
        lines.push({ k: 'log', t: 'services  redis still without auth (missed), test account still enabled' });
        lines.push({ k: 'res', t: 'nobody checks after the change  ·  a new service started last month, unnoticed' });
        verdict = { ok: true, text: { ar: 'تقسية يدوية مرة واحدة: الانحراف رجع من غير ما حد يلاحظ.', en: 'Hardened once by hand: drift returned unnoticed.' } };
        state = [{ k: 'open_ports', v: '3' }, { k: 'missed', v: 'redis auth, test account' }, { k: 'new_service', v: 'undetected' }];
        metrics = { ports: '3', services: '4', code: 'drifted' };
      }
    } else {
      lines.push({ k: 'log', t: 'baseline  CIS Level 1 for this OS  ·  approved image, version 4' });
      lines.push({ k: 'log', t: 'ports open  22,80,443  ·  all match the baseline' });
      lines.push({ k: 'log', t: 'services  only the three required  ·  redis bound to localhost with auth' });
      lines.push({ k: 'log', t: 'accounts  admin rotated, test and guest removed, MFA on admin' });
      lines.push({ k: 'res   drift scan weekly  ·  a new service opens a ticket within an hour' });
      verdict = { ok: false, text: { ar: 'الجهاز مطابق للخط الأساسي، وأي انحراف بيظهر في ساعة.', en: 'The host matches the baseline, and any drift surfaces within an hour.' } };
      state = [
        { k: 'baseline', v: 'CIS L1 v4, approved' },
        { k: 'open_ports', v: '3 (all required)' },
        { k: 'drift_scan', v: 'weekly + hourly alert' },
        { k: 'workload', v: 'running normally' }
      ];
      metrics = { ports: '3', services: '3', code: 'on baseline' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

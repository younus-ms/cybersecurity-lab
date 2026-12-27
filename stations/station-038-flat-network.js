// المحطة 38 — الشبكة المسطّحة: من جهاز موظف لسيرفر قاعدة البيانات.
// الفكرة: لما كل الأجهزة في نفس الشبكة، الجهاز المخترق بيشوف كل شيء ويتحرّك بحرية.
// الدفاع: تقسيم (segmentation) + جدار ناري بين الشرائح + مبدأ أقل صلاحية.
SEC.define({
  num: 38, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'شبكة مسطّحة: جهاز واحد يفتح كل شيء', en: 'A flat network: one host opens everything' },
  subtitle: { ar: 'كل الأجهزة بتشوف بعضها', en: 'every host sees every host' },
  card: {
    ar: 'جهاز موظف مخترق بيشوف سيرفر قاعدة البيانات وسيرفر النسخ الاحتياطي والدومين كنترولر. مفيش حاجة بينهم تمنع الاتصال.',
    en: 'A compromised staff laptop can see the database server, the backup server and the domain controller. Nothing between them stops a connection.'
  },
  fact: {
    ar: 'التقسيم مش رفاهية: هو اللي بيحدد حجم الخسارة. في شبكة واحدة، المهاجم بيتنقّل بسهولة (lateral movement) لأن كل اتصال مسموح افتراضيًا. مع شرائح وجدار ناري بينها، كل خطوة بتحتاج منفذًا مفتوحًا بسبب واضح — وأغلب الخطوات بتفشل.',
    en: 'Segmentation is not a luxury; it caps the loss. On one flat network an attacker moves freely, because every connection is allowed by default. With segments and a firewall between them, every step needs a port opened for a stated reason, and most steps fail.'
  },
  tryThis: {
    ar: 'شغّل الهجوم: من الجهاز المخترق للدومين كنترولر مباشرة. بعدها فعّل الدفاع: نفس الاتصال بيترفض، والحركة بتوقف عند شريحة المستخدمين.',
    en: 'Run the attack: from the compromised laptop straight to the domain controller. Then switch the defence on: the same connection is refused, and movement stops at the user segment.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> <b>التقسيم</b> بيحوّل الاختراق من «كل الشبكة» لـ«جهاز واحد». جدار ناري بين الشرائح، ومنافذ مفتوحة بسبب مكتوب، وحركة الإدارة عبر محطة وسيطة فقط.',
    en: '<b>Takeaway:</b> <b>Segmentation</b> turns a breach from "the whole network" into "one host". A firewall between segments, ports opened for a written reason, and admin traffic only through a jump host.'
  },
  source: { label: 'MITRE ATT&CK T1021 — Remote Services (lateral movement)', url: 'https://attack.mitre.org/techniques/T1021/' },
  mitre: 'T1021',
  target: {
    name: { ar: 'شبكة الشركة — من جهاز موظف مخترق', en: 'Corporate network — from a compromised laptop' },
    url: 'lan://10.0.0.0/16',
    stack: { ar: 'شبكة مسطّحة /16، كل الاتصالات مسموحة بين الأجهزة', en: 'a flat /16 where every host may reach every host' },
    holds: { ar: 'قاعدة البيانات وسيرفر النسخ والدومين كنترولر', en: 'the database, the backup server and the domain controller' }
  },
  control: {
    name: { ar: 'تقسيم + جدار ناري بين الشرائح', en: 'Segmentation + inter-segment firewall' },
    layer: { ar: 'طبقة الشبكة', en: 'the network layer' },
    how: {
      ar: 'شرائح منفصلة: مستخدمون (10.10)، خوادم تطبيقات (10.20)، قواعد بيانات (10.30)، إدارة (10.40). بينهم قواعد مسموحة فقط (443 من التطبيقات للقاعدة مثلًا). والإدارة عبر محطة وسيطة (jump host).',
      en: 'Separate segments: users (10.10), application servers (10.20), databases (10.30), management (10.40), with only stated rules between them (443 from apps to the database, for example) and administration through a jump host.'
    }
  },
  payload: {
    label: { ar: 'الهدف التالي', en: 'the next target' },
    value: '10.30.5.21:5432 (db01)',
    presets: [
      { label: { ar: 'قاعدة بيانات', en: 'database' }, value: '10.30.5.21:5432 (db01)' },
      { label: { ar: 'دومين كنترولر', en: 'domain controller' }, value: '10.40.1.10:445 (dc01)' },
      { label: { ar: 'سيرفر نسخ', en: 'backup server' }, value: '10.20.4.30:22 (bk01)' }
    ]
  },
  metrics: [
    { key: 'reach', label: { ar: 'وصل', en: 'reached' } },
    { key: 'segment', label: { ar: 'الشريحة', en: 'segment' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var lines = [], verdict, state = [], metrics;
    var isDb = /db01/.test(t), isDc = /dc01/.test(t), isBk = /bk01/.test(t);

    lines.push({ k: 'req', t: 'connect  ' + SEC.ascii(t) + '  from 10.10.3.77 (the compromised laptop)' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'route  10.0.0.0/16 directly connected  ·  no inter-segment policy' });
      lines.push({ k: 'res', t: isDb ? '5432/tcp open  ·  PostgreSQL 13.4 banner  ·  trust auth from 10.0.0.0/16'
        : isDc ? '445/tcp open  ·  SMB 3.1.1  ·  DC01.corp.example'
        : '22/tcp open  ·  OpenSSH 8.2  ·  backup keys readable' });
      lines.push({ k: 'log', t: 'auth   ' + (isDb ? 'no password needed (trust from the subnet)' : isDc ? 'guest session accepted' : 'key auth with a readable key') });
      lines.push({ k: 'note', t: { ar: 'الجهاز المخترق وصل للهدف في خطوة واحدة: مفيش حد بين الشرائح يسأل «ليه بتتكلم مع ده؟».', en: 'The compromised host reached the target in one step: nothing between the segments asked why it was talking to it.' } });
      verdict = { ok: true, text: { ar: 'الحركة الجانبية نجحت من غير أي عائق.', en: 'Lateral movement succeeded with no obstacle.' } };
      state = [
        { k: 'source', v: '10.10.3.77 (users)' },
        { k: 'target', v: t },
        { k: 'policy', v: 'none (flat /16)' },
        { k: 'next', v: 'from db01: dump credentials, reach dc01' }
      ];
      metrics = { reach: '✔', segment: isDb ? 'db' : isDc ? 'mgmt' : 'app', code: 'open' };
    } else {
      lines.push({ k: 'log', t: 'fw     10.10.0.0/16 → ' + (isDb ? '10.30.0.0/16:5432' : isDc ? '10.40.0.0/16:445' : '10.20.0.0/16:22') + '  DENY (no rule)' });
      lines.push({ k: 'res', t: 'connect  timeout (packets dropped, no RST)' });
      lines.push({ k: 'log', t: 'fw     allowed rules: 10.20 → 10.30:5432 (app only), 10.40 ← jump host only' });
      lines.push({ k: 'note', t: { ar: 'الاتصال اتقتل في الجدار الناري. الجهاز المخترق محبوس في شريحة المستخدمين، والخطوة الجاية بقت مسألة تانية خالص.', en: 'The connection died at the firewall. The compromised host is confined to the user segment, and the next step is a different problem entirely.' } });
      verdict = { ok: false, text: { ar: 'الحركة الجانبية اتوقفت على حدود الشريحة.', en: 'Lateral movement stopped at the segment boundary.' } };
      state = [
        { k: 'source', v: '10.10.3.77 (users)' },
        { k: 'target', v: t },
        { k: 'policy', v: 'DENY (no rule from users to this segment)' },
        { k: 'allowed_path', v: '10.20 (app) → 10.30:5432 only' }
      ];
      metrics = { reach: '✘', segment: isDb ? 'db' : isDc ? 'mgmt' : 'app', code: 'denied' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

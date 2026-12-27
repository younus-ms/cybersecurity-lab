// المحطة 95 — الثقة الصفرية: تحقق في كل طلب.
// الفكرة: «داخل الشبكة = موثوق» افتراض قديم. zero trust بيفترض إن الشبكة مخترقة،
// فكل طلب بيتحقق من الهوية والجهاز والسياق.
SEC.define({
  num: 95, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'الثقة الصفرية: تحقق في كل طلب', en: 'Zero trust: verify every request' },
  subtitle: { ar: 'الشبكة الداخلية مش موثوقة', en: 'The internal network is not trusted' },
  card: {
    ar: 'في النموذج القديم، أي جهاز داخل الشبكة بيوصل لقاعدة البيانات. في zero trust، الطلب بيتحقق من: مين، وإيه جهاز، وفين، وقبل كده كان بيعمل إيه.',
    en: 'In the old model any host inside the network reaches the database. Under zero trust, each request is checked for who, which device, from where, and what it did before.'
  },
  fact: {
    ar: 'المبادئ الثلاثة: <b>تحقق صريح</b> (هوية + جهاز + سياق)، <b>أقل صلاحية</b> (وصول لكل مورد على حدة، لا شبكة كاملة)، و<b>افترض الاختراق</b> (راقب وأوقف بسرعة). عمليًا: وكيل على الجهاز، سياسة لكل تطبيق، ووصول مؤقت بدل شبكة مسطّحة.',
    en: 'Three principles: <b>verify explicitly</b> (identity + device + context), <b>least privilege</b> (per-resource access, not the whole network), and <b>assume breach</b> (monitor and cut fast). In practice: an agent on the device, per-application policy, and temporary access instead of a flat network.'
  },
  tryThis: {
    ar: 'جرّب الوصول من جهاز مخترق في الشبكة القديمة والجديدة. بعدها فعّل الدفاع: تحقق من الجهاز والهوية لكل طلب.',
    en: 'Try access from a compromised host in the old model and the new one. Then switch the defence on: device and identity verification per request.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الشبكة مش هوية. <b>تحقق صريح + أقل صلاحية + افتراض الاختراق</b> بيخلّي الجهاز المخترق لا يساوي وصولًا.',
    en: '<b>Takeaway:</b> the network is not an identity. <b>Explicit verification + least privilege + assume breach</b> stop a compromised host from meaning access.'
  },
  source: { label: 'NIST SP 800-207 — Zero Trust Architecture', url: 'https://csrc.nist.gov/pubs/sp/800/207/final' },
  mitre: 'T1021',
  target: {
    name: { ar: 'شبكة داخلية — جهاز مخترق', en: 'An internal network — a compromised host' },
    url: 'zt://access/db-prod',
    stack: { ar: 'جهاز موظف مصاب', en: 'an infected employee laptop' },
    holds: { ar: 'قاعدة بيانات الإنتاج', en: 'the production database' }
  },
  control: {
    name: { ar: 'تحقق صريح لكل طلب', en: 'Explicit verification per request' },
    layer: { ar: 'طبقة الهوية', en: 'the identity layer' },
    how: {
      ar: 'الوصول بيتم عبر وكيل بيتحقق من هوية المستخدم وجهاز (مُدار؟ محدّث؟ بلا مؤشرات؟) وسياق الطلب، وبي grant جلسة قصيرة للتطبيق المطلوب فقط، وكل طلب بيتسجّل.',
      en: 'Access goes through a proxy that checks the user identity, the device (managed, patched, no indicators) and request context, granting a short session for that one application only, with every request logged.'
    }
  },
  payload: {
    label: { ar: 'نموذج الوصول', en: 'access model' },
    value: 'شبكة مسطّحة',
    presets: [
      { label: { ar: 'شبكة مسطّحة', en: 'flat network' }, value: 'شبكة مسطّحة' },
      { label: { ar: 'تقسيم شبكي فقط', en: 'segmentation only' }, value: 'تقسيم شبكي فقط' },
      { label: { ar: 'تحقق لكل طلب', en: 'verify per request' }, value: 'تحقق لكل طلب' }
    ]
  },
  metrics: [
    { key: 'reach', label: { ar: 'ما وصل له', en: 'reached' } },
    { key: 'device', label: { ar: 'فحص الجهاز', en: 'device check' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var flat = /مسطّحة/.test(t), seg = /تقسيم/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'attacker on host-ws14  ·  tries db-prod:5432  ·  model: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (flat) {
        lines.push({ k: 'log', t: 'tcp 5432 open to the whole /16  ·  connection accepted' });
        lines.push({ k: 'log', t: 'credentials from the local config  ·  access granted (network position = trust)' });
        lines.push({ k: 'res', t: 'full production database reachable from one infected laptop' });
        verdict = { ok: true, text: { ar: 'الجهاز المخترق وصل لقاعدة الإنتاج بمجرد وجوده في الشبكة.', en: 'The compromised host reached production just by being on the network.' } };
        state = [{ k: 'reach', v: 'production DB' }, { k: 'auth_basis', v: 'network position' }, { k: 'device_check', v: 'none' }];
        metrics = { reach: 'everything', device: 'none', code: 'trusted' };
      } else if (seg) {
        lines.push({ k: 'log', t: 'segment rule  workstation VLAN → database VLAN denied' });
        lines.push({ k: 'res', t: 'blocked  ·  but a jump host in the same segment is reachable and unmonitored' });
        verdict = { ok: true, text: { ar: 'التقسيم منع المسار المباشر، والمسار الجانبي لسه مفتوح.', en: 'Segmentation blocked the direct path; the side path is still open.' } };
        state = [{ k: 'reach', v: 'jump host' }, { k: 'auth_basis', v: 'network position' }, { k: 'device_check', v: 'none' }];
        metrics = { reach: 'jump host', device: 'none', code: 'partial' };
      } else {
        lines.push({ k: 'log', t: 'proxy  identity ok, device: unmanaged → deny  ·  session not issued' });
        lines.push({ k: 'res', t: 'no path to production from an unmanaged device, regardless of network position' });
        verdict = { ok: false, text: { ar: 'الجهاز غير المُدار منع الوصول قبل أي مصادقة على قاعدة البيانات.', en: 'The unmanaged device blocked access before any database authentication.' } };
        state = [{ k: 'reach', v: 'none' }, { k: 'auth_basis', v: 'identity + device + context' }, { k: 'session', v: 'not issued' }];
        metrics = { reach: 'none', device: 'enforced', code: 'denied' };
      }
    } else {
      lines.push({ k: 'log', t: 'proxy  identity: m.salem  ·  device: managed, patched, no indicators  ·  context: office hours, usual location' });
      lines.push({ k: 'log', t: 'grant  session for db-prod read-only, 30 minutes  ·  no lateral reach' });
      lines.push({ k: 'log', t: 'infected host attempt  device posture degraded (unsigned binary) → session revoked mid-use' });
      lines.push({ k: 'res   the attacker lost access in 40 seconds  ·  no production data read' });
      lines.push({ k: 'siem   posture change during a session → revoke + alert  ·  every request logged with identity and device' });
      verdict = { ok: false, text: { ar: 'الوصول اتسحب في 40 ثانية لأن حالة الجهاز اتغيّرت.', en: 'Access was revoked in 40 seconds because the device posture changed.' } };
      state = [
        { k: 'verification', v: 'identity + device + context' },
        { k: 'session', v: '30 min, per application' },
        { k: 'revocation', v: 'automatic on posture change' },
        { k: 'lateral', v: 'none' }
      ];
      metrics = { reach: 'none', device: 'enforced', code: 'revoked' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

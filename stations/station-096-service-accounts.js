// المحطة 96 — هوية الآلة: الحساب اللي محدش بيسأل عنه.
// الفكرة: حسابات الخدمة (service accounts) بتعيش سنين بكلمات سر ثابتة وصلاحيات واسعة،
// ومحدش بيديرها. المحطة بتوريك إزاي بتتحول لأفضل مدخل.
SEC.define({
  num: 96, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'هوية الآلة: الحساب اللي محدش بيسأل عنه', en: 'Machine identity: the account nobody asks about' },
  subtitle: { ar: 'حساب خدمة عمره سبع سنين', en: 'A service account seven years old' },
  card: {
    ar: 'حساب svc_backup بكلمة سر ثابتة من 2019، وله صلاحية قراءة كل المشاركات، ومحدش عارف مين مالكه. المهاجم بيلاقيه في الذاكرة وبيستخدمه بهدوء.',
    en: 'A svc_backup account with a static password from 2019, read rights on every share, and no known owner. An attacker finds it in memory and uses it quietly.'
  },
  fact: {
    ar: 'حسابات الخدمة بتفلت من كل الضوابط لأنها مش بتسجّل دخول بشري: مفيش MFA، ومفيش انتهاء صلاحية، ومفيش مالك. العلاج: <b>هوية مُدارة</b> (بلا كلمة سر أصلًا)، <b>صلاحية محددة</b>، <b>مالك مسجّل</b>، و<b>مراجعة استخدام</b> بتشيل الحسابات اللي مش بتستخدم.',
    en: 'Service accounts escape every control because they are not human logins: no MFA, no expiry, no owner. The fix: a <b>managed identity</b> (no password at all), <b>narrow permissions</b>, a <b>recorded owner</b>, and a <b>usage review</b> that removes accounts nothing uses.'
  },
  tryThis: {
    ar: 'جرّب الحساب القديم وشوف بيوصل لإيه. بعدها فعّل الدفاع: هوية مُدارة بلا كلمة سر وصلاحية محددة.',
    en: 'Run the old account and see what it reaches. Then switch the defence on: a managed identity with no password and narrow permissions.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الحساب بلا مالك هو الباب المفتوح. <b>هوية مُدارة + صلاحية محددة + مراجعة استخدام</b> هو الحل.',
    en: '<b>Takeaway:</b> an unowned account is an open door. <b>A managed identity + narrow permissions + usage review</b> is the fix.'
  },
  source: { label: 'MITRE ATT&CK T1078.002 — Domain Accounts', url: 'https://attack.mitre.org/techniques/T1078/002/' },
  mitre: 'T1078.002',
  target: {
    name: { ar: 'حساب خدمة في الدومين', en: 'A service account in the domain' },
    url: 'ad://svc_backup',
    stack: { ar: 'كلمة سر ثابتة، صلاحية واسعة', en: 'a static password, broad rights' },
    holds: { ar: 'الوصول لكل المشاركات', en: 'access to every share' }
  },
  control: {
    name: { ar: 'هوية مُدارة ومراجعة استخدام', en: 'A managed identity with usage review' },
    layer: { ar: 'طبقة الهوية', en: 'the identity layer' },
    how: {
      ar: 'الخدمات بتستخدم هوية مُدارة (شهادة قصيرة العمر أو توكن)، مفيش كلمة سر تُسرّب، والصلاحية محددة بالمورد، وكل حساب له مالك في السجل، ومراجعة ربع سنوية بتحذف غير المستخدم.',
      en: 'Services use a managed identity (a short-lived certificate or token) so no password can leak, permissions are scoped per resource, every account has an owner on record, and a quarterly review removes unused ones.'
    }
  },
  payload: {
    label: { ar: 'نوع هوية الخدمة', en: 'service identity type' },
    value: 'حساب بكلمة سر ثابتة',
    presets: [
      { label: { ar: 'كلمة سر ثابتة', en: 'static password' }, value: 'حساب بكلمة سر ثابتة' },
      { label: { ar: 'كلمة سر بتدور', en: 'rotated password' }, value: 'كلمة سر بتدور' },
      { label: { ar: 'هوية مُدارة', en: 'managed identity' }, value: 'هوية مُدارة' }
    ]
  },
  metrics: [
    { key: 'secret', label: { ar: 'سر قابل للسرقة', en: 'stealable secret' } },
    { key: 'reach', label: { ar: 'ما وصل له', en: 'reached' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var stat = /ثابتة/.test(t), rot = /بتدور/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'attacker with local admin on a member server  ·  identity: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (stat) {
        lines.push({ k: 'log', t: 'lsass dump  ·  svc_backup credential recovered (password from 2019, never changed)' });
        lines.push({ k: 'log', t: 'account rights: read on all shares, member of Backup Operators' });
        lines.push({ k: 'res', t: 'every file share readable  ·  no MFA  ·  no expiry  ·  no owner to notice' });
        verdict = { ok: true, text: { ar: 'حساب خدمة واحد فتح كل الملفات بهدوء.', en: 'One service account quietly opened every file.' } };
        state = [{ k: 'secret', v: 'password in memory' }, { k: 'reach', v: 'all shares' }, { k: 'owner', v: 'unknown' }, { k: 'mfa', v: 'n/a' }];
        metrics = { secret: 'password', reach: 'all shares', code: 'silent' };
      } else if (rot) {
        lines.push({ k: 'log', t: 'password rotates every 30 days  ·  but stored in a script on the same server' });
        lines.push({ k: 'log', t: 'attacker reads the script, waits for the rotation, reads it again' });
        lines.push({ k: 'res', t: 'the rotation changed nothing for the attacker' });
        verdict = { ok: true, text: { ar: 'التدوير بلا خزنة آمنة = تدوير شكلي.', en: 'Rotation without a safe store is rotation in name only.' } };
        state = [{ k: 'secret', v: 'script on the same host' }, { k: 'rotation', v: '30 days, irrelevant' }, { k: 'reach', v: 'all shares' }];
        metrics = { secret: 'script', reach: 'all shares', code: 'pointless' };
      } else {
        lines.push({ k: 'log', t: 'no password exists  ·  the service authenticates with a short-lived certificate' });
        lines.push({ k: 'log', t: 'certificate bound to the host identity  ·  valid 1 hour  ·  cannot be replayed elsewhere' });
        lines.push({ k: 'res', t: 'nothing in memory to steal  ·  the dump yields no reusable credential' });
        verdict = { ok: false, text: { ar: 'مفيش سر يُسرق: الهوية مُدارة بشهادة قصيرة العمر.', en: 'No secret to steal: a managed identity with a short-lived certificate.' } };
        state = [{ k: 'secret', v: 'none' }, { k: 'credential_ttl', v: '1 hour, host-bound' }, { k: 'reach', v: 'one share' }];
        metrics = { secret: 'none', reach: 'one share', code: 'managed' };
      }
    } else {
      lines.push({ k: 'log', t: 'inventory  every service identity has an owner and a purpose on record' });
      lines.push({ k: 'log', t: 'credentials  managed identities only  ·  certificates 1 hour, host-bound, auto-renewed' });
      lines.push({ k: 'log', t: 'permissions  one share per identity  ·  no Backup Operators membership' });
      lines.push({ k: 'res   memory dump yields no credential  ·  quarterly review removed 31 unused identities' });
      lines.push({ k: 'siem   a service identity used from an unexpected host → alert and block' });
      verdict = { ok: false, text: { ar: 'مفيش سر في الذاكرة، والصلاحية محددة، والحسابات غير المستخدمة اتشالت.', en: 'No secret in memory, narrow permissions, and unused accounts removed.' } };
      state = [
        { k: 'credential', v: 'managed identity, 1h' },
        { k: 'owner', v: 'recorded for all' },
        { k: 'permissions', v: 'one share each' },
        { k: 'review', v: '31 removed this quarter' }
      ];
      metrics = { secret: 'none', reach: 'none', code: 'controlled' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

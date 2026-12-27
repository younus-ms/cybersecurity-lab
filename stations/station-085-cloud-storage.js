// المحطة 85 — تخزين سحابي مكشوف: الحاوية العامة.
// الفكرة: خطأ واحد في سياسة الحاوية بيخلي كل الملفات للعالم. المحطة بتوريك
// الفرق بين ACL عام وسياسة صريحة، وإزاي الكشف الدوري بيلاقي المكشوف.
SEC.define({
  num: 85, cat: 'cloud', icon: SEC.ICON.cloud,
  title: { ar: 'تخزين سحابي مكشوف: الحاوية العامة', en: 'Exposed cloud storage: the public bucket' },
  subtitle: { ar: 'سياسة واحدة، ومليون ملف للعالم', en: 'One policy, a million files for the world' },
  card: {
    ar: 'حاوية فيها نسخ احتياطية للعملاء بإعداد «عام للقراءة» بتبقى قابلة للفهرسة ومتاحة لأي شخص — بدون كلمة سر ولا أثر في السجل.',
    en: 'A bucket of customer backups set to public-read is listable and readable by anyone, with no password and no trace in your logs.'
  },
  fact: {
    ar: 'ثلاث حالات شائعة: <b>ACL عام على الحاوية</b>، <b>سياسة على مستوى الحاوية بتسمح للجميع</b>، و<b>كائن واحد عام</b> بسبب رابط مشاركة. العلاج: <b>منع الوصول العام على مستوى المؤسسة</b>، سياسات صريحة بالهوية، تشفير، وتسجيل وصول، وفحص دوري بيكتشف أي حاوية عامة.',
    en: 'Three common cases: <b>a public ACL on the bucket</b>, <b>a bucket policy allowing everyone</b>, and <b>one public object</b> from a share link. The fix: <b>organisation-level public access block</b>, identity-based policies, encryption, access logging, and a periodic scan that finds any public bucket.'
  },
  tryThis: {
    ar: 'جرّب الإعدادات الثلاثة وشوف مين يقدر يقرا. بعدها فعّل الدفاع: منع عام على مستوى المؤسسة وفحص دوري.',
    en: 'Try the three settings and see who can read. Then switch the defence on: an organisation-level block and a periodic scan.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الحاوية العامة مش خطأ إعداد صغير، هي تسريب كامل بلا سجل. <b>منع عام + سياسة هوية + فحص دوري</b>.',
    en: '<b>Takeaway:</b> a public bucket is not a small misconfiguration, it is a full leak with no log. <b>A public-access block + identity policy + periodic scan</b>.'
  },
  source: { label: 'MITRE ATT&CK T1530 — Data from Cloud Storage', url: 'https://attack.mitre.org/techniques/T1530/' },
  mitre: 'T1530',
  target: {
    name: { ar: 'حاوية نسخ احتياطية', en: 'A backup bucket' },
    url: 's3://acme-customer-backups',
    stack: { ar: 'حاوية بملفات عملاء', en: 'a bucket holding customer files' },
    holds: { ar: 'نسخ احتياطية لعملاء', en: 'customer backups' }
  },
  control: {
    name: { ar: 'منع الوصول العام وسياسة هوية', en: 'Public access blocked, identity policy' },
    layer: { ar: 'طبقة السحابة', en: 'the cloud layer' },
    how: {
      ar: 'منع الوصول العام على مستوى المؤسسة، سياسات مبنية على الهوية لا على العامة، تشفير بمفتاح مُدار، تسجيل وصول لكل قراءة، وفحص دوري بيكتشف أي حاوية أو كائن عام.',
      en: 'Organisation-wide public access block, identity-based policies rather than anonymous grants, encryption under a managed key, access logging for every read, and a periodic scan that flags any public bucket or object.'
    }
  },
  payload: {
    label: { ar: 'إعداد الحاوية', en: 'bucket setting' },
    value: 'ACL عام للقراءة',
    presets: [
      { label: { ar: 'ACL عام', en: 'public ACL' }, value: 'ACL عام للقراءة' },
      { label: { ar: 'سياسة تسمح للجميع', en: 'policy allows everyone' }, value: 'سياسة تسمح للجميع' },
      { label: { ar: 'منع عام وسياسة هوية', en: 'blocked, identity policy' }, value: 'منع عام وسياسة هوية' }
    ]
  },
  metrics: [
    { key: 'access', label: { ar: 'وصول مجهول', en: 'anonymous access' } },
    { key: 'logged', label: { ar: 'مسجَّل', en: 'logged' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var acl = /ACL/.test(t), pol = /سياسة تسمح/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'bucket  acme-customer-backups  ·  setting: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (acl) {
        lines.push({ k: 'log', t: 'GET /?list-type=2  →  200  ·  1,204,883 objects listed anonymously' });
        lines.push({ k: 'res', t: 'anonymous read of every object  ·  no credentials needed  ·  access log not enabled' });
        lines.push({ k: 'log', t: 'objects include invoices/, contracts/, db-dumps/  ·  412 GB' });
        verdict = { ok: true, text: { ar: 'مليون ملف قابل للقراءة المجهولة، وبلا سجل.', en: 'A million objects anonymously readable, with no log.' } };
        state = [{ k: 'anonymous_read', v: 'yes' }, { k: 'listing', v: 'enabled' }, { k: 'access_log', v: 'off' }, { k: 'objects', v: '1.2M' }];
        metrics = { access: 'anonymous', logged: 'no', code: 'exposed' };
      } else if (pol) {
        lines.push({ k: 'log', t: 'policy  Principal: "*"  Action: s3:GetObject  Resource: bucket/*' });
        lines.push({ k: 'res', t: 'objects readable if the name is known  ·  listing disabled (partial mitigation)' });
        lines.push({ k: 'note', t: { ar: 'منع الفهرسة بيقلل الاكتشاف، مش الوصول. الاسم لو اتسرّب، الملف بيتقري.', en: 'Disabling listing reduces discovery, not access. If a name leaks, the object is read.' } });
        verdict = { ok: true, text: { ar: 'قراءة مجهولة بالاسم، والفهرسة مقفولة.', en: 'Anonymous read by name, with listing blocked.' } };
        state = [{ k: 'anonymous_read', v: 'by name' }, { k: 'listing', v: 'blocked' }, { k: 'access_log', v: 'off' }];
        metrics = { access: 'by name', logged: 'no', code: 'partial' };
      } else {
        lines.push({ k: 'log', t: 'public access block  on  ·  policy requires an authenticated principal with the read role' });
        lines.push({ k: 'res', t: 'anonymous request → 403  ·  authorised read logged' });
        verdict = { ok: false, text: { ar: 'الطلب المجهول اترفض.', en: 'The anonymous request was refused.' } };
        state = [{ k: 'anonymous_read', v: 'denied' }, { k: 'access_log', v: 'on' }];
        metrics = { access: 'denied', logged: 'yes', code: 'closed' };
      }
    } else {
      lines.push({ k: 'log', t: 'org policy  public access block enforced on every bucket  ·  new public bucket creation rejected' });
      lines.push({ k: 'log', t: 'access  only the backup service role  ·  reads logged with principal and object' });
      lines.push({ k: 'log', t: 'encryption  SSE-KMS with a dedicated key  ·  versioning on  ·  MFA delete for removal' });
      lines.push({ k: 'res   periodic scan: 0 public buckets, 0 public objects across 84 buckets' });
      lines.push({ k: 'siem   anonymous attempt → 403 + alert  ·  a public policy change → alert in 60s' });
      verdict = { ok: false, text: { ar: 'مفيش حاوية عامة، وكل قراءة مسجَّلة.', en: 'No public bucket, and every read is logged.' } };
      state = [
        { k: 'public_access', v: 'blocked at org level' },
        { k: 'reads', v: 'authenticated + logged' },
        { k: 'encryption', v: 'SSE-KMS, dedicated key' },
        { k: 'scan', v: '84 buckets, 0 public' }
      ];
      metrics = { access: 'denied', logged: 'yes', code: 'enforced' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

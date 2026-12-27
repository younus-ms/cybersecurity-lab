// المحطة 86 — صلاحيات السحابة: الدور اللي بيسمح بكل حاجة.
// الفكرة: سياسة واحدة فيها * على كل الخدمات بتحوّل خدمة صغيرة لمفتاح للشركة كلها.
// المحطة بتوريك تحليل الصلاحيات وإزاي أقل صلاحية بتقلل الأثر.
SEC.define({
  num: 86, cat: 'cloud', icon: SEC.ICON.cloud,
  title: { ar: 'صلاحيات السحابة: الدور اللي بيسمح بكل حاجة', en: 'Cloud permissions: the role that allows everything' },
  subtitle: { ar: 'نجمة واحدة، وكل الشركة مكشوفة', en: 'One wildcard, and the whole account is exposed' },
  card: {
    ar: 'خدمة تحويل صور عندها دور بصلاحية * على كل الخدمات. لو الخدمة اتخترقت، المهاجم بيقرا كل التخزين وبيعدّل كل قواعد البيانات — بنفس الصلاحية.',
    en: 'An image-resizing service runs with a role that has * on every service. If the service is compromised, the attacker reads all storage and edits every database with the same permission.'
  },
  fact: {
    ar: 'الصلاحية بتتحلل على ثلاث: <b>مين</b> (الدور)، <b>على إيه</b> (المورد)، و<b>بيعمل إيه</b> (الأفعال). الدور الواسع بيكسر <b>أقل صلاحية</b>، وبيخلي <b>حدود الأثر</b> (blast radius) غير موجودة. وأدوات تحليل الصلاحيات بتكشف: أفعال غير مستخدمة، ووصول لم يحدث أبدًا، وأدوار قابلة للانتحال.',
    en: 'A permission has three parts: <b>who</b> (the role), <b>on what</b> (the resource) and <b>doing what</b> (the actions). A broad role breaks <b>least privilege</b> and removes any <b>blast radius</b> limit. Permission analysers find unused actions, access never exercised, and roles that can be assumed by others.'
  },
  tryThis: {
    ar: 'جرّب الأدوار الثلاثة وشوف نطاق الأثر. بعدها فعّل الدفاع: صلاحية محددة بالمورد والفعل، ومراجعة دورية.',
    en: 'Try the three roles and watch the blast radius. Then switch the defence on: permission limited by resource and action, with periodic review.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الدور الواسع بيسهّل الاختراق. <b>أقل صلاحية + مراجعة استخدام + حدود أثر</b> بيخلّي الاختراق محدودًا.',
    en: '<b>Takeaway:</b> a broad role makes the breach easy. <b>Least privilege + usage review + blast-radius limits</b> keep a breach bounded.'
  },
  source: { label: 'MITRE ATT&CK T1078.004 — Cloud Accounts', url: 'https://attack.mitre.org/techniques/T1078/004/' },
  mitre: 'T1078.004',
  target: {
    name: { ar: 'حساب سحابي — دور الخدمة', en: 'A cloud account — a service role' },
    url: 'iam://role/image-resizer',
    stack: { ar: 'سياسة واحدة بصلاحية كاملة', en: 'one policy with full permissions' },
    holds: { ar: 'كل موارد الحساب', en: 'every resource in the account' }
  },
  control: {
    name: { ar: 'أقل صلاحية وحدود أثر', en: 'Least privilege and blast-radius limits' },
    layer: { ar: 'طبقة السحابة', en: 'the cloud layer' },
    how: {
      ar: 'كل دور بياخد الأفعال اللي بيستخدمها فعليًا على الموارد المحددة فقط، وأدوار الخدمات مش قابلة للانتحال من البشر، ومراجعة ربع سنوية بتشيل الصلاحيات غير المستخدمة، وحدود على مستوى الحساب تمنع الأثر الواسع.',
      en: 'Each role gets only the actions it actually uses on named resources, service roles cannot be assumed by humans, a quarterly review removes unused permissions, and account-level guardrails cap the wide impact.'
    }
  },
  payload: {
    label: { ar: 'نطاق الدور', en: 'role scope' },
    value: 'نجمة على كل الخدمات',
    presets: [
      { label: { ar: 'نجمة على كل الخدمات', en: 'wildcard on all services' }, value: 'نجمة على كل الخدمات' },
      { label: { ar: 'قراءة فقط على الكل', en: 'read-only everywhere' }, value: 'قراءة فقط على الكل' },
      { label: { ar: 'فعل واحد على مورد واحد', en: 'one action, one resource' }, value: 'فعل واحد على مورد واحد' }
    ]
  },
  metrics: [
    { key: 'services', label: { ar: 'خدمات متاحة', en: 'services' } },
    { key: 'records', label: { ar: 'سجلات مكشوفة', en: 'records exposed' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var star = /نجمة/.test(t), ro = /قراءة فقط/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'exploit  image-resizer RCE  ·  then use its role  ·  scope: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (star) {
        lines.push({ k: 'log', t: 'sts  assumed role image-resizer (Action: "*", Resource: "*")' });
        lines.push({ k: 'log', t: 's3     list + read 84 buckets  ·  1.2M objects' });
        lines.push({ k: 'log', t: 'rds    modify: snapshot exported to an attacker bucket' });
        lines.push({ k: 'res', t: 'full account takeover from one small service  ·  412 GB and 3 databases' });
        verdict = { ok: true, text: { ar: 'خدمة صغيرة بقت مفتاح الحساب كله.', en: 'A small service became the key to the whole account.' } };
        state = [{ k: 'role', v: 'image-resizer' }, { k: 'actions', v: '*' }, { k: 'buckets_readable', v: '84' }, { k: 'db_modified', v: 'yes' }];
        metrics = { services: 'all', records: '1.2M + 3 DBs', code: 'takeover' };
      } else if (ro) {
        lines.push({ k: 'log', t: 'sts  assumed role with read-only on every service' });
        lines.push({ k: 'log', t: 's3 + rds read  ·  no write, no snapshot export' });
        lines.push({ k: 'res', t: 'data exposure remains  ·  integrity intact' });
        verdict = { ok: true, text: { ar: 'القراءة مفتوحة والكتابة مقفولة: تسريب بلا تدمير.', en: 'Read is open and write is closed: a leak without destruction.' } };
        state = [{ k: 'actions', v: 'read-only everywhere' }, { k: 'data_exposed', v: 'yes' }, { k: 'write', v: 'blocked' }];
        metrics = { services: 'read all', records: '1.2M', code: 'leak' };
      } else {
        lines.push({ k: 'log', t: 'sts  assumed role: s3:PutObject on arn:aws:s3:::image-cache/* only' });
        lines.push({ k: 'log', t: 's3   write to image-cache  ·  read other buckets denied  ·  rds denied' });
        lines.push({ k: 'res', t: 'attacker can pollute the cache  ·  cannot reach customer data' });
        verdict = { ok: true, text: { ar: 'الأثر محدود بحاوية واحدة، لكن لازم مراجعة الاستخدام.', en: 'The impact is limited to one bucket, but usage still needs review.' } };
        state = [{ k: 'actions', v: 's3:PutObject' }, { k: 'resource', v: 'image-cache/*' }, { k: 'customer_data', v: 'unreachable' }];
        metrics = { services: '1', records: '0', code: 'bounded' };
      }
    } else {
      lines.push({ k: 'log', t: 'role  image-resizer  ·  actions: s3:PutObject, s3:GetObject  ·  resource: image-cache/*' });
      lines.push({ k: 'log', t: 'trust policy  only the task role of the resizer service  ·  humans cannot assume it' });
      lines.push({ k: 'log', t: 'guardrail  account-level deny on snapshot export and on public bucket creation' });
      lines.push({ k: 'res   exploit contained: cache writable only, no data read, snapshot export denied' });
      lines.push({ k: 'siem   unused-permission report: 0 unused actions after the quarterly review' });
      verdict = { ok: false, text: { ar: 'الاختراق حصل، والأثر محصور في حاوية واحدة بلا بيانات.', en: 'The breach happened, and the impact is one bucket with no data.' } };
      state = [
        { k: 'actions', v: '2, on one bucket' },
        { k: 'trust', v: 'service only, not human' },
        { k: 'guardrail', v: 'snapshot export denied' },
        { k: 'review', v: 'quarterly, 0 unused' }
      ];
      metrics = { services: '1', records: '0', code: 'contained' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

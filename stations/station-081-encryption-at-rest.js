// المحطة 81 — التشفير أثناء التخزين: المفتاح هو كل الحكاية.
// الفكرة: قرص مشفر ومفتاحه على نفس السيرفر مش تشفير. المحطة بتوريك الفرق بين
// تشفير بلا فصل مفاتيح وتشفير بمفاتيح منفصلة، وإزاي نسخة القرص بتفضح الأول.
SEC.define({
  num: 81, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'التشفير أثناء التخزين: المفتاح هو كل الحكاية', en: 'Encryption at rest: the key is the whole story' },
  subtitle: { ar: 'قرص مشفر ومفتاحه جانبه', en: 'An encrypted disk with its key next to it' },
  card: {
    ar: 'لو المفتاح متخزن على نفس الجهاز أو في نفس النسخة الاحتياطية، فالتشفير بيحمي من سرقة القرص فقط — ومش بيحمي من المهاجم اللي دخل الجهاز.',
    en: 'If the key sits on the same host or in the same backup, encryption only protects against a stolen disk, not against an attacker who reached the host.'
  },
  fact: {
    ar: 'التشفير أثناء التخزين بيعتمد على <b>فصل المفتاح عن البيانات</b>: المفتاح في خدمة مفاتيح منفصلة (KMS أو HSM)، بصلاحية محدودة، وبتسجيل كل استخدام. و<b>تشفير الغلاف</b> (envelope encryption): مفتاح بيانات لكل ملف، مشفر بمفتاح رئيسي، فتدوير المفتاح الرئيسي مايحتاجش إعادة تشفير كل حاجة.',
    en: 'Encryption at rest depends on <b>separating the key from the data</b>: keys live in a separate key service (KMS or HSM), with limited access and every use logged. <b>Envelope encryption</b> uses a data key per file wrapped by a master key, so rotating the master does not require re-encrypting everything.'
  },
  tryThis: {
    ar: 'جرّب المفتاح المحلي وشوف نسخة القرص بتفضح إيه. بعدها فعّل الدفاع: مفتاح في خدمة منفصلة بصلاحية محدودة وتسجيل.',
    en: 'Run the local key and see what a disk copy exposes. Then switch the defence on: a key in a separate service with limited access and logging.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> تشفير بمفتاح جانبه = تعمية لا حماية. <b>فصل المفتاح + خدمة مفاتيح + تسجيل الاستخدام</b> هو التشفير.',
    en: '<b>Takeaway:</b> encryption with the key beside it is obfuscation. <b>Key separation + a key service + usage logging</b> is encryption.'
  },
  source: { label: 'NIST SP 800-57 — Recommendation for Key Management', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },
  mitre: 'T1552.001',
  target: {
    name: { ar: 'قرص بيانات العملاء', en: 'The customer data volume' },
    url: 'gov://storage/customer-vol',
    stack: { ar: 'LUKS بمفتاح محلي', en: 'LUKS with a local key file' },
    holds: { ar: 'بيانات العملاء أثناء التخزين', en: 'customer data at rest' }
  },
  control: {
    name: { ar: 'مفتاح في خدمة منفصلة ومحدودة الصلاحية', en: 'A key in a separate, restricted key service' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'مفاتيح البيانات مشفرة بمفتاح رئيسي في KMS/HSM، والوصول للمفتاح محدود بدور واحد، وكل فك تشفير بيتسجّل، وتدوير دوري بلا انقطاع.',
      en: 'Data keys are wrapped by a master key in a KMS/HSM, key access is limited to one role, every decryption is logged, and rotation is scheduled without downtime.'
    }
  },
  payload: {
    label: { ar: 'مكان المفتاح', en: 'key location' },
    value: 'ملف على نفس السيرفر',
    presets: [
      { label: { ar: 'ملف على نفس السيرفر', en: 'file on the same host' }, value: 'ملف على نفس السيرفر' },
      { label: { ar: 'متغير بيئة', en: 'environment variable' }, value: 'متغير بيئة' },
      { label: { ar: 'خدمة مفاتيح منفصلة', en: 'separate key service' }, value: 'خدمة مفاتيح منفصلة' }
    ]
  },
  metrics: [
    { key: 'disk', label: { ar: 'قرص مسروق', en: 'stolen disk' } },
    { key: 'host', label: { ar: 'جهاز مخترق', en: 'compromised host' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var file = /ملف على/.test(t), env = /متغير/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'attack  read the customer volume  ·  key: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (file) {
        lines.push({ k: 'log', t: 'disk copy mounted on another machine  ·  /etc/keys/vol.key found in the same image' });
        lines.push({ k: 'res', t: 'cryptsetup open with the local key  ·  volume decrypted offline  ·  1.2M customer rows' });
        lines.push({ k: 'log', t: 'the key was inside the backup too  ·  every historical copy is readable' });
        verdict = { ok: true, text: { ar: 'المفتاح في نفس الصورة: التشفير ما حماش حاجة.', en: 'The key was in the same image: encryption protected nothing.' } };
        state = [{ k: 'key_location', v: 'local file' }, { k: 'decrypted_offline', v: 'yes' }, { k: 'rows_exposed', v: '1.2M' }];
        metrics = { disk: 'readable', host: 'readable', code: 'obfuscation' };
      } else if (env) {
        lines.push({ k: 'log', t: 'process environment readable via /proc  ·  DATA_KEY present in plain text' });
        lines.push({ k: 'res', t: 'key extracted from a running process  ·  volume decrypted' });
        lines.push({ k: 'note', t: { ar: 'متغير بيئة أفضل من ملف، لكنه لسه على نفس الجهاز ومقروء من العملية.', en: 'An environment variable beats a file, but it still lives on the host and is readable from the process.' } });
        verdict = { ok: true, text: { ar: 'المفتاح اتقري من العملية: نفس المشكلة بشكل أنضف.', en: 'The key was read from the process: the same problem, tidier.' } };
        state = [{ k: 'key_location', v: 'env var' }, { k: 'read_from', v: '/proc/<pid>/environ' }, { k: 'decrypted', v: 'yes' }];
        metrics = { disk: 'safe', host: 'readable', code: 'partial' };
      } else {
        lines.push({ k: 'log', t: 'kms  decrypt request from an unauthorised principal  ·  denied' });
        lines.push({ k: 'res', t: 'volume unreadable without a key grant  ·  no key material on the host' });
        verdict = { ok: false, text: { ar: 'المفتاح مش على الجهاز، والطلب من غير صلاحية اترفض.', en: 'No key material on the host, and an unauthorised request was refused.' } };
        state = [{ k: 'key_location', v: 'KMS, no local material' }, { k: 'unauthorised_decrypt', v: 'denied' }, { k: 'logged', v: 'yes' }];
        metrics = { disk: 'safe', host: 'blocked', code: 'protected' };
      }
    } else {
      lines.push({ k: 'log', t: 'kms  master key in HSM  ·  data keys wrapped per volume  ·  rotation 90 days' });
      lines.push({ k: 'log', t: 'access  one service role may call Decrypt  ·  every call logged with principal and volume' });
      lines.push({ k: 'log', t: 'disk copy  no key material in the image  ·  decrypt from another host requires the service role' });
      lines.push({ k: 'siem   decrypt volume outside business hours → alert  ·  key use from a new principal → alert' });
      lines.push({ k: 'res   rotation completed with zero downtime  ·  old data keys kept only for decryption' });
      verdict = { ok: false, text: { ar: 'فصل كامل: لا مادة مفتاح على الجهاز، وكل استخدام مسجَّل.', en: 'Fully separated: no key material on the host, and every use logged.' } };
      state = [
        { k: 'key_store', v: 'HSM-backed KMS' },
        { k: 'key_on_host', v: 'none' },
        { k: 'usage_logged', v: 'principal + volume' },
        { k: 'rotation', v: '90 days, zero downtime' }
      ];
      metrics = { disk: 'safe', host: 'blocked', code: 'enforced' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

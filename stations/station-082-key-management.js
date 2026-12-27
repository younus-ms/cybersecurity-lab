// المحطة 82 — إدارة المفاتيح: مفتاح واحد لا يدور = مفتاح محروق.
// الفكرة: المفتاح اللي بيعيش سنين وبيستخدمه كل الفريق هو أخطر من مفيش تشفير.
// المحطة بتوريك التدوير، وفصل المهام، وإزاي مفتاح واحد بيسقط كل شيء.
SEC.define({
  num: 82, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'إدارة المفاتيح: مفتاح واحد بيسقط كل شيء', en: 'Key management: one key brings it all down' },
  subtitle: { ar: 'تدوير، فصل مهام، وتشفير غلاف', en: 'Rotation, separation of duties, envelope encryption' },
  card: {
    ar: 'مفتاح واحد عمره خمس سنين، معروف لعشرة مهندسين، ومستخدم في كل خدمة. لو اتسرّب، كل بياناتك مكشوفة — ومفيش طريقة تدوّر بلا انقطاع، لأن كل حاجة بتعتمد عليه.',
    en: 'One key, five years old, known to ten engineers, used by every service. If it leaks, all your data is exposed, and you cannot rotate without downtime because everything depends on it.'
  },
  fact: {
    ar: 'أربع قواعد لإدارة المفاتيح: <b>تدوير</b> دوري (ومفتاح لكل غرض)، <b>فصل مهام</b> (اللي بيستخدم المفتاح مش اللي بيوافق على إنشائه)، <b>سجل استخدام</b> لكل عملية، و<b>تشفير غلاف</b> بحيث تدوير المفتاح الرئيسي مايلمسش البيانات نفسها.',
    en: 'Four rules: scheduled <b>rotation</b> (and one key per purpose), <b>separation of duties</b> (the user of a key is not its approver), <b>usage logging</b> for every operation, and <b>envelope encryption</b> so rotating the master does not touch the data itself.'
  },
  tryThis: {
    ar: 'جرّب مفتاحًا واحدًا بلا تدوير وشوف أثر التسريب. بعدها فعّل الدفاع: مفاتيح لكل غرض، تدوير مجدول، وفصل مهام.',
    en: 'Run a single un-rotated key and see the impact of a leak. Then switch the defence on: per-purpose keys, scheduled rotation, and separation of duties.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المفتاح أصل، لازم يتدار زيه زي أي أصل. <b>مفتاح لكل غرض + تدوير + فصل مهام</b> بيحوّل التسريب من كارثة لحادث محدود.',
    en: '<b>Takeaway:</b> a key is an asset and must be managed like one. <b>A key per purpose + rotation + separation of duties</b> turns a leak from a catastrophe into a bounded incident.'
  },
  source: { label: 'NIST SP 800-57 Part 1 Rev. 5 — Key Management', url: 'https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final' },
  mitre: 'T1552.001',
  target: {
    name: { ar: 'مفاتيح الشركة', en: 'The company keys' },
    url: 'gov://kms/keys',
    stack: { ar: 'مفتاح واحد لكل شيء', en: 'one key for everything' },
    holds: { ar: 'كل بيانات مشفرة', en: 'every encrypted dataset' }
  },
  control: {
    name: { ar: 'مفتاح لكل غرض مع تدوير وفصل مهام', en: 'Per-purpose keys with rotation and separation of duties' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'مفاتيح منفصلة لكل غرض (نسخ، قاعدة، تخزين، توقيع)، تدوير كل 90 يومًا تلقائيًا، إنشاء المفتاح بيتطلب موافقة شخص تاني، وكل استخدام مسجَّل بمن استخدمه ولأي غرض.',
      en: 'Separate keys per purpose (backup, database, storage, signing), automatic rotation every 90 days, key creation requiring a second approver, and every use logged with who and for what.'
    }
  },
  payload: {
    label: { ar: 'حالة المفاتيح', en: 'key state' },
    value: 'مفتاح واحد بلا تدوير',
    presets: [
      { label: { ar: 'مفتاح واحد بلا تدوير', en: 'one key, no rotation' }, value: 'مفتاح واحد بلا تدوير' },
      { label: { ar: 'مفاتيح منفصلة بلا تدوير', en: 'separate, no rotation' }, value: 'مفاتيح منفصلة بلا تدوير' },
      { label: { ar: 'منفصلة بتدوير', en: 'separate with rotation' }, value: 'منفصلة بتدوير' }
    ]
  },
  metrics: [
    { key: 'blast', label: { ar: 'نطاق التسريب', en: 'blast radius' } },
    { key: 'rotate', label: { ar: 'التدوير', en: 'rotation' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var one = /مفتاح واحد/.test(t), norot = /بلا تدوير/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'incident  a key leaked in a public repo  ·  keys: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (one) {
        lines.push({ k: 'log', t: 'the leaked key is the only key  ·  used by backups, the database, storage and signing' });
        lines.push({ k: 'res', t: 'every encrypted dataset is now readable  ·  rotation needs a full stop of all services' });
        lines.push({ k: 'log', t: 'rotation estimated 14 hours of downtime  ·  no rollback plan' });
        lines.push({ k: 'note', t: { ar: 'مفتاح واحد معناه تسريب واحد بيسقط كل شيء، وتدوير واحد بيوقف كل شيء.', en: 'One key means one leak brings everything down, and one rotation stops everything.' } });
        verdict = { ok: true, text: { ar: 'تسريب واحد: كل البيانات مكشوفة و14 ساعة توقف للتدوير.', en: 'One leak: all data exposed and 14 hours of downtime to rotate.' } };
        state = [{ k: 'keys', v: '1' }, { k: 'data_exposed', v: 'all' }, { k: 'rotation_downtime', v: '14 hours' }];
        metrics = { blast: 'everything', rotate: '14h outage', code: 'critical' };
      } else {
        lines.push({ k: 'log', t: 'the leaked key protects backups only  ·  database and storage keys are separate' });
        lines.push({ k: 'res', t: 'exposure limited to backup archives  ·  rotation still needs a maintenance window' });
        verdict = { ok: true, text: { ar: 'النطاق محدود، لكن التدوير لسه بيتطلب نافذة صيانة.', en: 'The blast radius is limited, but rotation still needs a maintenance window.' } };
        state = [{ k: 'keys', v: '4, per purpose' }, { k: 'data_exposed', v: 'backups only' }, { k: 'rotation', v: 'manual, window needed' }];
        metrics = { blast: 'backups', rotate: 'window', code: 'limited' };
      }
    } else {
      lines.push({ k: 'log', t: 'keys  4 per purpose  ·  leaked key protects backups only, revoked in 4 minutes' });
      lines.push({ k: 'log', t: 'rotation  automatic every 90 days  ·  old key kept for decrypt only, then destroyed' });
      lines.push({ k: 'log', t: 'approval  creating a key needs two people  ·  using a key needs one role' });
      lines.push({ k: 'res   re-encryption of backups ran in the background  ·  zero downtime' });
      lines.push({ k: 'siem   key use outside its purpose → alert  ·  key creation without a second approver → blocked' });
      verdict = { ok: false, text: { ar: 'التسريب اتحدّ بأربع دقايق، والتدوير حصل بلا توقف.', en: 'The leak was bounded in four minutes, and rotation happened without downtime.' } };
      state = [
        { k: 'keys', v: '4, per purpose' },
        { k: 'revoked', v: '4 minutes' },
        { k: 'rotation', v: 'automatic, 90 days' },
        { k: 'separation', v: 'creator ≠ approver' }
      ];
      metrics = { blast: 'one purpose', rotate: 'automatic', code: 'contained' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

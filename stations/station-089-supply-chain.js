// المحطة 89 — سلسلة التوريد: الحزمة اللي بتتسمى زي حزمتك.
// الفكرة: خلط التبعيات (dependency confusion) — حزمة داخلية باسم عام، والمهاجم
// بينشر حزمة بنفس الاسم على المستودع العام بإصدار أعلى. المحطة بتوريك الحماية.
SEC.define({
  num: 89, cat: 'govern', icon: SEC.ICON.govern,
  title: { ar: 'سلسلة التوريد: الحزمة اللي بتتسمى زي حزمتك', en: 'Supply chain: the package that shares your name' },
  subtitle: { ar: 'خلط التبعيات وقفل الإصدارات', en: 'Dependency confusion and pinned versions' },
  card: {
    ar: 'حزمة داخلية اسمها acme-auth. المهاجم بينشر acme-auth بإصدار 99.0.0 على المستودع العام، والمدير بيسحبها لأن رقمها أعلى — والكود بيتنفّذ عندك.',
    en: 'An internal package named acme-auth. An attacker publishes acme-auth 99.0.0 to the public registry, and your package manager pulls it because the version is higher, then runs their code.'
  },
  fact: {
    ar: 'الخلط بيحصل لما <b>اسم الحزمة الداخلية مش محجوز في المستودع العام</b>، والمدير بيدوّر في الاتنين. الحماية: <b>نطاق محجوز</b> (scope) للحزم الداخلية، <b>تثبيت الإصدارات</b> بقفل (lockfile) وتحقق من التجزئة، <b>مصدر واحد</b> للحزم الداخلية، و<b>SBOM</b> + توقيع للمخرجات.',
    en: 'Confusion happens when the <b>internal name is not reserved publicly</b> and the manager searches both registries. The fix: a <b>reserved scope</b> for internal packages, <b>pinned versions</b> with a lockfile and integrity check, <b>one source</b> for internal packages, and an <b>SBOM</b> with signed artefacts.'
  },
  tryThis: {
    ar: 'جرّب السحب من مستودعين وشوف الحزمة الغريبة بتوصل. بعدها فعّل الدفاع: نطاق محجوز وقفل إصدارات وتوقيع.',
    en: 'Pull from both registries and watch the foreign package arrive. Then switch the defence on: a reserved scope, pinned versions and signing.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> اسم حزمة غير محجوز = دعوة مفتوحة. <b>نطاق + قفل إصدارات + مصدر واحد + SBOM</b> هو الدفاع.',
    en: '<b>Takeaway:</b> an unreserved package name is an open invitation. <b>A scope + pinned versions + one source + an SBOM</b> is the defence.'
  },
  source: { label: 'MITRE ATT&CK T1195.002 — Compromise Software Supply Chain', url: 'https://attack.mitre.org/techniques/T1195/002/' },
  mitre: 'T1195.002',
  target: {
    name: { ar: 'مدير الحزم — التبعيات', en: 'The package manager — dependencies' },
    url: 'npm://registry',
    stack: { ar: 'مستودعان بلا نطاق محجوز', en: 'two registries with no reserved scope' },
    holds: { ar: 'كود البناء والتشغيل', en: 'build and runtime code' }
  },
  control: {
    name: { ar: 'نطاق محجوز وقفل إصدارات', en: 'A reserved scope and pinned versions' },
    layer: { ar: 'طبقة الحكم', en: 'the governance layer' },
    how: {
      ar: 'الحزم الداخلية كلها تحت نطاق محجوز (acme/…) مسجّل عندك، والمدير موجّه للمستودع الداخلي فقط لهذا النطاق، والقفل بيحدد الإصدار والتجزئة، والبناء بيرفض أي حزمة مش في الـSBOM.',
      en: 'Internal packages live under a reserved scope registered to you, the manager routes that scope to the internal registry only, the lockfile pins version and integrity, and the build rejects any package not in the SBOM.'
    }
  },
  payload: {
    label: { ar: 'إعداد التبعيات', en: 'dependency setup' },
    value: 'مستودعان بلا نطاق',
    presets: [
      { label: { ar: 'مستودعان بلا نطاق', en: 'two registries, no scope' }, value: 'مستودعان بلا نطاق' },
      { label: { ar: 'قفل إصدارات فقط', en: 'lockfile only' }, value: 'قفل إصدارات فقط' },
      { label: { ar: 'نطاق وقفل وتوقيع', en: 'scope, lockfile, signing' }, value: 'نطاق وقفل وتوقيع' }
    ]
  },
  metrics: [
    { key: 'version', label: { ar: 'الإصدار المسحوب', en: 'version pulled' } },
    { key: 'script', label: { ar: 'سكربت تنفيذ', en: 'install script' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var two = /بلا نطاق/.test(t), lock = /قفل/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'npm install  ·  dependency acme-auth (internal)  ·  setup: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (two) {
        lines.push({ k: 'log', t: 'resolving acme-auth  ·  public registry has 99.0.0  ·  internal has 2.4.1' });
        lines.push({ k: 'res', t: 'highest version wins → acme-auth@99.0.0 from the public registry' });
        lines.push({ k: 'log', t: 'postinstall script  node ./setup.js  ·  reads env, posts to 203.0.113.44' });
        verdict = { ok: true, text: { ar: 'الحزمة الغريبة اشتغلت، وسكربت التثبيت نفّذ كودًا.', en: 'The foreign package won, and its install script executed code.' } };
        state = [{ k: 'resolved', v: 'acme-auth@99.0.0 (public)' }, { k: 'install_script', v: 'ran' }, { k: 'registry_check', v: 'none' }];
        metrics = { version: '99.0.0', script: 'ran', code: 'hijacked' };
      } else if (lock) {
        lines.push({ k: 'log', t: 'lockfile present  ·  but it was regenerated in the last merge' });
        lines.push({ k: 'res', t: 'lockfile now pins 99.0.0 with a matching hash  ·  hash matches the malicious package' });
        lines.push({ k: 'note', t: { ar: 'القفل بيحمي لو اتولّد من مصدر موثوق. لو حد جدّده بعد التعديل، بيقفل الإصدار الخبيث بإحكام.', en: 'A lockfile protects you if it was generated from a trusted source. Regenerated after the change, it pins the malicious version firmly.' } });
        verdict = { ok: true, text: { ar: 'القفل قفل الإصدار الخبيث بدل ما يمنعه.', en: 'The lockfile pinned the malicious version instead of preventing it.' } };
        state = [{ k: 'resolved', v: '99.0.0, hash matches' }, { k: 'regenerated', v: 'in the last merge' }, { k: 'source_verified', v: 'no' }];
        metrics = { version: '99.0.0', script: 'ran', code: 'pinned bad' };
      } else {
        lines.push({ k: 'log', t: 'scope @acme/auth routed to the internal registry only' });
        lines.push({ k: 'res', t: 'public acme-auth ignored  ·  internal 2.4.1 installed  ·  integrity verified' });
        verdict = { ok: false, text: { ar: 'النطاق منع البحث العام أصلًا.', en: 'The scope prevented the public lookup entirely.' } };
        state = [{ k: 'resolved', v: '2.4.1 (internal)' }, { k: 'public_lookup', v: 'not performed' }, { k: 'integrity', v: 'verified' }];
        metrics = { version: '2.4.1', script: 'none', code: 'clean' };
      }
    } else {
      lines.push({ k: 'log', t: 'reserved scope  @acme/* registered  ·  public registration of the name blocked by the registry' });
      lines.push({ k: 'log', t: 'routing  @acme/* → internal registry only  ·  no fallback to public' });
      lines.push({ k: 'log', t: 'lockfile  pinned with integrity hashes  ·  install scripts disabled by default in CI' });
      lines.push({ k: 'res   build verified against the SBOM  ·  1 unknown package rejected before install' });
      lines.push({ k: 'siem   new dependency outside the SBOM → build fails, alert to the platform team' });
      verdict = { ok: false, text: { ar: 'الاسم محجوز، والسحب مقفول، وأي حزمة غريبة بتوقف البناء.', en: 'The name is reserved, resolution is locked, and any unknown package stops the build.' } };
      state = [
        { k: 'scope', v: '@acme/* reserved' },
        { k: 'registry', v: 'internal only, no fallback' },
        { k: 'lockfile', v: 'pinned + integrity' },
        { k: 'sbom', v: 'enforced at build' }
      ];
      metrics = { version: '2.4.1', script: 'disabled', code: 'verified' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

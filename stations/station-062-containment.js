// المحطة 62 — الاحتواء: قطع الانتشار من غير ما تضيّع الدليل.
// الفكرة: الاحتواء الخاطئ (إطفاء الجهاز، حذف الحساب) بيمنع الانتشار وبيضيّع الأدلة.
// المحطة بتقارن ثلاث طرق احتواء وتأثيرها على التحقيق.
SEC.define({
  num: 62, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'الاحتواء: اقطع الانتشار من غير ما تضيّع الدليل', en: 'Containment: stop the spread without losing the evidence' },
  subtitle: { ar: 'عزل الشبكة بدل إطفاء الجهاز', en: 'Network isolation instead of powering it off' },
  card: {
    ar: 'إطفاء الجهاز بيقطع الاتصال، لكنه بيمسح الذاكرة اللي فيها العملية الخبيثة ومفاتيح التشفير. عزل الشبكة بيقطع الانتشار ويسيب الجهاز حي.',
    en: 'Powering a host off cuts the connection but wipes the memory that holds the malicious process and its keys. Network isolation stops the spread and leaves the host alive.'
  },
  fact: {
    ar: 'ثلاث طرق شائعة: <b>إطفاء الجهاز</b> (يمسح الذاكرة، وممكن يخرّب أدلة على القرص)، <b>عزل الشبكة</b> (يحفظ الحالة الحيّة ويقطع الانتشار)، <b>تعطيل الحساب</b> (يقطع الوصول لكن ممكن ينبّه المهاجم). الاختيار بيعتمد على: هل المهاجم نشط دلوقتي، وهل محتاج دليلًا حيًا؟',
    en: 'Three common methods: <b>power off</b> (clears memory, can damage disk evidence), <b>network isolation</b> (preserves live state, stops spread), <b>disable the account</b> (cuts access but can alert the attacker). The choice depends on: is the attacker active now, and do you need live evidence?'
  },
  tryThis: {
    ar: 'جرّب الطرق الثلاثة وقارن: الانتشار اتوقف؟ والدليل فضل؟ بعدها فعّل الدفاع: عزل شبكي مع الحفاظ على الحالة الحيّة.',
    en: 'Try all three and compare: did the spread stop, and did the evidence survive? Then switch the defence on: network isolation with live state preserved.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الاحتواء قرار بيكلّف دليلًا. <b>عزل الشبكة أولًا</b>، وإطفاء الجهاز آخر خيار، وتعطيل الحساب بعد فهم نشاط المهاجم.',
    en: '<b>Takeaway:</b> containment costs evidence. <b>Isolate the network first</b>, power off last, and disable accounts only after understanding the attacker\'s activity.'
  },
  source: { label: 'NIST SP 800-61 Rev. 2 — Containment, eradication and recovery', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1486',
  target: {
    name: { ar: 'محطة مصابة داخل الشبكة', en: 'An infected workstation inside the network' },
    url: 'ir://host-ws14/contain',
    stack: { ar: 'انتشار عبر SMB إلى مشاركات مشتركة', en: 'spreading over SMB to shared folders' },
    holds: { ar: 'الاتصال بالشبكة الداخلية', en: 'its connection to the internal network' }
  },
  control: {
    name: { ar: 'عزل شبكي مع حفظ الحالة الحيّة', en: 'Network isolation preserving live state' },
    layer: { ar: 'طبقة الاستجابة', en: 'the response layer' },
    how: {
      ar: 'العزل بيتم بقاعدة شبكة على المنفذ (quarantine VLAN) بتحتفظ بالقناة الإدارية للتحقيق، وتجميد العملية الخبيثة (suspend) بدل قتلها، وأخذ صورة ذاكرة قبل أي تغيير.',
      en: 'Isolation uses a switch-level quarantine VLAN that keeps a management path for investigation, suspends the malicious process rather than killing it, and takes a memory image before any change.'
    }
  },
  payload: {
    label: { ar: 'طريقة الاحتواء', en: 'containment method' },
    value: 'إطفاء الجهاز',
    presets: [
      { label: { ar: 'إطفاء الجهاز', en: 'power off' }, value: 'إطفاء الجهاز' },
      { label: { ar: 'تعطيل الحساب', en: 'disable account' }, value: 'تعطيل الحساب' },
      { label: { ar: 'عزل شبكي', en: 'network isolation' }, value: 'عزل شبكي' }
    ]
  },
  metrics: [
    { key: 'spread', label: { ar: 'الانتشار', en: 'spread' } },
    { key: 'evidence', label: { ar: 'الدليل', en: 'evidence' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var off = /إطفاء/.test(t), acct = /تعطيل/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'action  ' + SEC.ascii(t) + '  on host-ws14 (pid 5120 encrypting shares)' });

    if (!p.defended) {
      if (off) {
        lines.push({ k: 'log', t: 'power off  ·  process killed by shutdown  ·  RAM cleared' });
        lines.push({ k: 'res', t: 'spread stopped on this host  ·  memory evidence gone  ·  encryption key unrecoverable' });
        lines.push({ k: 'log', t: 'filesystem  three encrypted files left half-written by the abrupt shutdown' });
        lines.push({ k: 'note', t: { ar: 'الانتشار وقف، لكن اللي كان في الذاكرة ضاع: العملية، المفاتيح، واتصالات الشبكة.', en: 'The spread stopped, but everything in memory is gone: the process, the keys, the network connections.' } });
        verdict = { ok: false, text: { ar: 'الانتشار اتوقف والدليل الحي ضاع.', en: 'Spread stopped, live evidence lost.' } };
        state = [{ k: 'spread', v: 'stopped on this host' }, { k: 'memory', v: 'lost' }, { k: 'disk', v: 'partly damaged' }];
        metrics = { spread: 'stopped', evidence: 'lost', code: 'costly' };
      } else if (acct) {
        lines.push({ k: 'log', t: 'account disabled  ·  current sessions revoked' });
        lines.push({ k: 'res', t: 'the host keeps running  ·  the malicious process runs as SYSTEM, unaffected' });
        lines.push({ k: 'log', t: 'attacker  notices the revocation, switches to another account within 6 minutes' });
        verdict = { ok: true, text: { ar: 'الحساب اتقفل، والعملية لسه شغالة بصلاحية أعلى.', en: 'The account is disabled and the process keeps running with higher rights.' } };
        state = [{ k: 'spread', v: 'continues as SYSTEM' }, { k: 'memory', v: 'intact' }, { k: 'attacker', v: 'switched account' }];
        metrics = { spread: 'continues', evidence: 'intact', code: 'wrong lever' };
      } else {
        lines.push({ k: 'log', t: 'quarantine VLAN applied  ·  management path kept on a separate interface' });
        lines.push({ k: 'log', t: 'process suspended (not killed)  ·  memory image captured before any change' });
        lines.push({ k: 'res', t: 'spread stopped  ·  live state preserved  ·  attacker sees a dead host, not a blocked account' });
        verdict = { ok: false, text: { ar: 'الانتشار اتوقف والحالة الحيّة محفوظة.', en: 'Spread stopped with live state preserved.' } };
        state = [{ k: 'spread', v: 'stopped' }, { k: 'memory', v: 'imaged' }, { k: 'process', v: 'suspended' }];
        metrics = { spread: 'stopped', evidence: 'kept', code: 'contained' };
      }
    } else {
      lines.push({ k: 'log', t: 'playbook  IR-02 containment  ·  step 1 isolate, step 2 image memory, step 3 suspend, step 4 verify no other host' });
      lines.push({ k: 'log', t: 'switch   port moved to quarantine VLAN  ·  management path on a separate NIC' });
      lines.push({ k: 'log', t: 'memory   full image captured  ·  sha256 recorded  ·  process suspended, handles preserved' });
      lines.push({ k: 'log', t: 'sweep    SMB connections from ws14 → 2 other hosts identified and isolated before they encrypted' });
      lines.push({ k: 'res', t: 'spread stopped on 3 hosts  ·  evidence complete  ·  timeline reconstructable' });
      verdict = { ok: false, text: { ar: 'الانتشار اتوقف على تلات أجهزة، والدليل كامل للتحقيق.', en: 'Spread stopped on three hosts, with complete evidence for the investigation.' } };
      state = [
        { k: 'isolation', v: 'quarantine VLAN' },
        { k: 'memory', v: 'imaged, hash recorded' },
        { k: 'process', v: 'suspended with handles' },
        { k: 'lateral_hosts', v: '2 found and isolated' }
      ];
      metrics = { spread: 'stopped x3', evidence: 'complete', code: 'playbook' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

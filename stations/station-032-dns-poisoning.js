// المحطة 32 — تسميم DNS: العنوان الصح يتحوّل لعنوان المهاجم.
// الفكرة: DNS مش بيتحقق من هوية المجيب. لو المهاجم سبق الرد الحقيقي، الاسم بيتخزّن بعنوانه.
// الدفاع: DNSSEC + منفذ مصدر عشوائي + ترميز 0x20 + محلّل داخلي موثوق.
SEC.define({
  num: 32, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'تسميم DNS: bank.example بيشاور على المهاجم', en: 'DNS poisoning: bank.example points at the attacker' },
  subtitle: { ar: 'أول رد بيكسب', en: 'the first reply wins' },
  card: {
    ar: 'المحلّل بيسأل عن عنوان، والمهاجم يبعت ردًا مزوّرًا قبل الرد الحقيقي. العنوان الغلط بيتخزّن مؤقتًا، وكل المستخدمين بيمشوا عليه.',
    en: 'The resolver asks for an address and the attacker answers first with a forged reply. The wrong address is cached, and every user follows it.'
  },
  fact: {
    ar: 'DNS التقليدي بيثق في أول رد مطابق لرقم المعاملة. مساحة التخمين: رقم المعاملة 16 بت + منفذ المصدر. المنفذ الثابت أو الضيق بيقلّلها لدرجة إن التسميم بقى عمليًا. الحلول: <b>DNSSEC</b> (توقيع الإجابات) و<b>منفذ مصدر عشوائي</b> و<b>ترميز 0x20</b> (حالة الأحرف في الاسم).',
    en: 'Classic DNS trusts the first reply that matches the transaction id. The guessing space is 16 bits plus the source port. A fixed or narrow port shrinks it enough to make poisoning practical. The fixes: <b>DNSSEC</b> (signed answers), a <b>random source port</b> and <b>0x20 encoding</b> (letter case in the queried name).'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف العنوان المزوّر في الكاش والطلب بيتوجّه للمهاجم. بعدها فعّل الدفاع: الرد من غير توقيع DNSSEC مرفوض، والمنفذ عشوائي.',
    en: 'Run the attack and watch the forged address land in the cache and the request go to the attacker. Then switch the defence on: an unsigned reply is refused and the source port is random.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> DNS بلا توقيع = إمكانية توجيه أي اسم. <b>DNSSEC</b> + <b>منفذ عشوائي</b> + <b>محلّل داخلي</b> بيفلتر، ومراقبة أي تغيير في العناوين.',
    en: '<b>Takeaway:</b> unsigned DNS means any name can be redirected. <b>DNSSEC</b>, a <b>random source port</b> and a filtering <b>internal resolver</b>, with monitoring for address changes.'
  },
  source: { label: 'MITRE ATT&CK T1557 — Adversary-in-the-Middle (name resolution poisoning)', url: 'https://attack.mitre.org/techniques/T1557/' },
  mitre: 'T1557.001',
  target: {
    name: { ar: 'محلّل DNS الداخلي للشركة', en: 'Corporate internal DNS resolver' },
    url: 'udp://10.0.0.53:53',
    stack: { ar: 'محلّل بيقبل ردود غير موقّعة، منفذ مصدر ثابت', en: 'resolver accepting unsigned replies on a fixed source port' },
    holds: { ar: 'كل أسماء الأنظمة الداخلية وأسماء البنوك اللي الموظفين بيستخدموها', en: 'every internal name plus the bank names staff use' }
  },
  control: {
    name: { ar: 'DNSSEC + منفذ عشوائي + محلّل موثوق', en: 'DNSSEC + random port + trusted resolver' },
    layer: { ar: 'طبقة الاستدلال', en: 'the resolution layer' },
    how: {
      ar: 'DNSSEC بيتحقق من توقيع كل إجابة، فأي رد مزوّر بيترفض. والمنفذ بيتغير لكل استعلام، وترميز 0x20 بيخلّي تخمين الاسم أصعب. والخروج لـ53 من غير المحلّل الداخلي ممنوع.',
      en: 'DNSSEC verifies the signature on every answer, so a forged reply is refused. The source port changes per query, 0x20 encoding makes the name harder to guess, and direct egress to port 53 is blocked except through the internal resolver.'
    }
  },
  payload: {
    label: { ar: 'الاسم المستهدف', en: 'the name targeted' },
    value: 'bank.example',
    presets: [
      { label: { ar: 'بنك', en: 'bank' }, value: 'bank.example' },
      { label: { ar: 'نظام داخلي', en: 'internal system' }, value: 'erp.corp.example' },
      { label: { ar: 'اسم غير مهم', en: 'a harmless name' }, value: 'weather.example' }
    ]
  },
  metrics: [
    { key: 'ttl', label: { ar: 'مدة التخزين', en: 'cached for' } },
    { key: 'hit', label: { ar: 'المستخدمون المتأثرون', en: 'users affected' } },
    { key: 'valid', label: { ar: 'توقيع', en: 'signature' } }
  ],
  run: function (p) {
    var name = (p.payload || '').trim();
    var important = /bank|erp/i.test(name);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'query  ' + name + '  A  ?  (txid 0x4a1f, sport 33333 — fixed)' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'attacker  floods 4,096 forged replies guessing txid/sport' });
      lines.push({ k: 'log', t: 'resolver  accepted reply from 203.0.113.44: ' + name + ' A 203.0.113.44  TTL 86400' });
      lines.push({ k: 'res', t: 'cache  ' + name + ' → 203.0.113.44  (86400 s)' });
      lines.push({ k: 'log', t: 'clients  412 lookups served from cache  ·  TLS certificate mismatch ignored by 6 users' });
      lines.push({ k: 'note', t: { ar: 'الاسم صح، العنوان غلط. المستخدم بيكتب العنوان الصح ويوصل لموقع المهاجم — والشهادة مختلفة، بس قليل اللي بيبص.', en: 'The name is right and the address is wrong. The user types the correct name and lands on the attacker, and the certificate is different, though few people look.' } });
      verdict = { ok: true, text: important
        ? { ar: 'التسميم نجح: ' + name + ' بقى بيشاور على المهاجم لمدة يوم كامل.', en: 'Poisoning worked: ' + name + ' points at the attacker for a full day.' }
        : { ar: 'التسميم نجح تقنيًا، لكن الاسم ده مش حسّاس.', en: 'The poisoning worked technically, though this name is not sensitive.' } };
      state = [
        { k: 'queried', v: name },
        { k: 'answer', v: '203.0.113.44 (attacker)' },
        { k: 'ttl', v: '86,400 s' },
        { k: 'signature', v: 'none (no DNSSEC)' },
        { k: 'source_port', v: 'fixed 33333' },
        { k: 'affected_clients', v: '412' }
      ];
      metrics = { ttl: '86,400 s', hit: '412', valid: '—' };
    } else {
      lines.push({ k: 'log', t: 'resolver  query ' + name + ' A  sport=48731 (random per query), name encoded 0x20' });
      lines.push({ k: 'log', t: 'attacker  forged reply arrives late (sport mismatch) → ignored' });
      lines.push({ k: 'res', t: 'answer  ' + name + ' A 198.51.100.20  RRSIG valid  (DNSSEC)' });
      lines.push({ k: 'log', t: 'policy  egress udp/53 blocked except the internal resolver' });
      lines.push({ k: 'note', t: { ar: 'الرد المزوّر ما اتقبلش: المنفذ غلط والتوقيع غايب. الاستعلام الحقيقي رجع بتوقيع صحيح.', en: 'The forged reply was not accepted: wrong port, no signature. The real answer came back signed.' } });
      verdict = { ok: false, text: { ar: 'التسميم اترفض: DNSSEC والمنفذ العشوائي.', en: 'The poisoning was refused by DNSSEC and the random port.' } };
      state = [
        { k: 'queried', v: name },
        { k: 'answer', v: '198.51.100.20 (real, signed)' },
        { k: 'dnssec', v: 'RRSIG valid' },
        { k: 'source_port', v: 'random per query' },
        { k: '0x20', v: 'enabled' }
      ];
      metrics = { ttl: '300 s', hit: '0', valid: '✔' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

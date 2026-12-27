// المحطة 83 — إعداد TLS: النسخة والشهادة والانتهاء.
// الفكرة: TLS مش مفتاح سحري؛ النسخة القديمة والشهادة المنتهية بيسقّطوا الحماية.
// المحطة بتوريك ثلاث حالات: TLS 1.0، شهادة منتهية، وإعداد حديث مع HSTS.
SEC.define({
  num: 83, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'إعداد TLS: النسخة والشهادة والانتهاء', en: 'TLS configuration: version, certificate, expiry' },
  subtitle: { ar: 'التشفير بيضعف من الإعداد لا من الخوارزمية', en: 'Encryption weakens in configuration, not in the algorithm' },
  card: {
    ar: 'TLS 1.0 مع شيفرة ضعيفة بيسمح بالهبوط والكسر، وشهادة منتهية بتدرّب المستخدم على تجاهل التحذير — والتحذير اللي بيتجاهل هو ثغرة.',
    en: 'TLS 1.0 with a weak cipher allows downgrade and decryption, and an expired certificate trains users to click through warnings, which is itself the vulnerability.'
  },
  fact: {
    ar: 'ثلاث نقاط بتتظبط: <b>النسخة</b> (1.2 كحد أدنى، و1.3 أفضل)، <b>الشيفرات</b> (منع الضعيفة والتجارية)، و<b>الشهادة</b> (صادرة من جهة معروفة، صالحة، وبتتجدد آليًا). وزيهم <b>HSTS</b> عشان يمنع الهبوط لـHTTP. والمراقبة: تنبيه قبل انتهاء الشهادة بـ30 يومًا.',
    en: 'Three things get configured: the <b>version</b> (1.2 minimum, 1.3 preferred), the <b>ciphers</b> (no weak or export suites), and the <b>certificate</b> (trusted issuer, valid, auto-renewed). Plus <b>HSTS</b> to prevent a downgrade to HTTP. And monitoring: an alert 30 days before expiry.'
  },
  tryThis: {
    ar: 'جرّب الإعدادات الثلاثة وشوف نتيجة الفحص. بعدها فعّل الدفاع: إعداد حديث، تجديد آلي، وتنبيه انتهاء.',
    en: 'Try the three configurations and see the scan result. Then switch the defence on: a modern config, auto-renewal and an expiry alert.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التشفير بيسقط بالإعداد، مش بالخوارزمية. <b>1.2+ وشيفرات قوية وشهادة مُدارة وHSTS</b> هو الحد الأدنى.',
    en: '<b>Takeaway:</b> encryption fails through configuration, not algorithm. <b>1.2+ with strong ciphers, a managed certificate and HSTS</b> is the floor.'
  },
  source: { label: 'OWASP Transport Layer Security Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html' },
  mitre: 'T1557',
  target: {
    name: { ar: 'موقع الشركة — إعداد TLS', en: 'The company site — its TLS config' },
    url: 'tls://shop.example',
    stack: { ar: 'موازن تحميل بإعداد قديم', en: 'a load balancer on an old config' },
    holds: { ar: 'سرية الجلسة', en: 'session confidentiality' }
  },
  control: {
    name: { ar: 'TLS 1.3 وشهادة مُدارة وHSTS', en: 'TLS 1.3, a managed certificate and HSTS' },
    layer: { ar: 'طبقة الشبكة', en: 'the network layer' },
    how: {
      ar: 'TLS 1.2 كحد أدنى و1.3 مفضّل، شيفرات حديثة فقط، شهادة بتتجدد آليًا مع تنبيه قبل 30 يومًا، وHSTS لمدة سنة مع preload، وفحص دوري بالإعداد.',
      en: 'TLS 1.2 minimum with 1.3 preferred, modern ciphers only, a certificate that renews automatically with a 30-day alert, HSTS for a year with preload, and a periodic configuration scan.'
    }
  },
  payload: {
    label: { ar: 'الإعداد', en: 'configuration' },
    value: 'TLS 1.0 وشهادة منتهية',
    presets: [
      { label: { ar: 'TLS 1.0 وشهادة منتهية', en: 'TLS 1.0, expired cert' }, value: 'TLS 1.0 وشهادة منتهية' },
      { label: { ar: 'TLS 1.2 وشهادة صالحة', en: 'TLS 1.2, valid cert' }, value: 'TLS 1.2 وشهادة صالحة' },
      { label: { ar: 'TLS 1.3 وHSTS', en: 'TLS 1.3 and HSTS' }, value: 'TLS 1.3 وHSTS' }
    ]
  },
  metrics: [
    { key: 'grade', label: { ar: 'التقييم', en: 'grade' } },
    { key: 'downgrade', label: { ar: 'الهبوط', en: 'downgrade' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var old = /1\.0/.test(t), mid = /1\.2/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'tls scan  shop.example:443  ·  config: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (old) {
        lines.push({ k: 'log', t: 'protocols  1.0, 1.1, 1.2  ·  ciphers include RC4 and 3DES  ·  no HSTS' });
        lines.push({ k: 'log', t: 'certificate  expired 47 days ago  ·  browsers warn on every visit' });
        lines.push({ k: 'res', t: 'downgrade to 1.0 possible  ·  mitm can force RC4  ·  users trained to click through warnings' });
        verdict = { ok: true, text: { ar: 'إعداد قديم وشهادة منتهية: الهبوط ممكن والمستخدم بيتدرّب على تجاهل التحذير.', en: 'An old config and an expired certificate: downgrade is possible and users are trained to ignore warnings.' } };
        state = [{ k: 'protocols', v: '1.0, 1.1, 1.2' }, { k: 'weak_ciphers', v: 'RC4, 3DES' }, { k: 'cert', v: 'expired 47 days' }, { k: 'hsts', v: 'none' }];
        metrics = { grade: 'F', downgrade: 'possible', code: 'broken' };
      } else if (mid) {
        lines.push({ k: 'log', t: 'protocols  1.2  ·  modern ciphers  ·  certificate valid 41 days left' });
        lines.push({ k: 'log', t: 'no HSTS  ·  no auto-renewal  ·  no expiry alert' });
        lines.push({ k: 'res', t: 'solid today, one missed renewal away from an outage' });
        verdict = { ok: true, text: { ar: 'الإعداد جيد، والشهادة بلا تجديد آلي: العطل مسألة وقت.', en: 'The config is good; without auto-renewal the outage is a matter of time.' } };
        state = [{ k: 'protocols', v: '1.2' }, { k: 'cert', v: 'valid, 41 days' }, { k: 'renewal', v: 'manual' }, { k: 'hsts', v: 'none' }];
        metrics = { grade: 'B', downgrade: 'blocked', code: 'fragile' };
      } else {
        lines.push({ k: 'log', t: 'protocols  1.3 preferred, 1.2 minimum  ·  AEAD ciphers only' });
        lines.push({ k: 'log', t: 'hsts  max-age=31536000  ·  includeSubDomains  ·  preload' });
        lines.push({ k: 'res', t: 'downgrade blocked at the protocol level  ·  certificate auto-renewed 60 days before expiry' });
        verdict = { ok: false, text: { ar: 'إعداد حديث: الهبوط ممنوع والشهادة مُدارة.', en: 'A modern config: downgrade blocked and the certificate is managed.' } };
        state = [{ k: 'protocols', v: '1.3 / 1.2' }, { k: 'hsts', v: '1 year, preload' }, { k: 'renewal', v: 'automatic' }];
        metrics = { grade: 'A', downgrade: 'blocked', code: 'hardened' };
      }
    } else {
      lines.push({ k: 'log', t: 'scan  1.3 + 1.2 only  ·  AEAD ciphers  ·  0 weak suites  ·  HSTS preload' });
      lines.push({ k: 'log', t: 'certificate  managed, renews 60 days ahead  ·  alert at 30 days if renewal fails' });
      lines.push({ k: 'log', t: 'monitoring  weekly external scan  ·  config change opens a ticket and re-scans' });
      lines.push({ k: 'res   grade A  ·  no downgrade path  ·  no expiry outage in 3 years' });
      verdict = { ok: false, text: { ar: 'تقييم A: لا هبوط، ولا انقطاع بسبب شهادة.', en: 'Grade A: no downgrade path and no certificate outage.' } };
      state = [
        { k: 'protocols', v: '1.3 / 1.2 only' },
        { k: 'weak_suites', v: '0' },
        { k: 'renewal', v: 'automatic + alert' },
        { k: 'scan', v: 'weekly, change-triggered' }
      ];
      metrics = { grade: 'A', downgrade: 'blocked', code: 'managed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

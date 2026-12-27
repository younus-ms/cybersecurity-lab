// المحطة 55 — تجاوز IDS: التشفير والتقسيم والتهجين.
// الفكرة: التوقيع بيدوّر على نمط ثابت. المهاجم بيغيّر شكل الطلب: تقسيم على حزم،
// تشفير، أو ترميز. الدفاع: فحص على مستوى التطبيق + إعادة التجميع + كشف بالسلوك.
SEC.define({
  num: 55, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'تجاوز IDS: لما التوقيع ميشوفش', en: 'Evading the IDS: when the signature goes blind' },
  subtitle: { ar: 'تقسيم، ترميز، وتشفير', en: 'Fragmentation, encoding, encryption' },
  card: {
    ar: 'التوقيع بيدوّر على نص معروف. لو الحمولة اتقسمت على حزم أو اتشفّرت، التوقيع مش بيلاقيها. المحطة بتوريك الفرق بين كشف الشبكة وكشف التطبيق.',
    en: 'A signature looks for a known string. If the payload is split across packets or encrypted, the signature does not find it. This station shows the difference between network detection and application detection.'
  },
  fact: {
    ar: 'ثلاث طرق معروفة: <b>التقسيم</b> (الحمولة موزّعة على حزم، والتوقيع بيقرا كل حزمة لوحدها)، <b>الترميز</b> (URL encoding أو double encoding)، و<b>التشفير</b> (TLS، فالتوقيع بيشوف عنوان الوجهة بس). الحل: <b>إعادة تجميع الجلسة</b>، وفحص على مستوى التطبيق، وكشف بالسلوك مش بالنص.',
    en: 'Three known methods: <b>fragmentation</b> (the payload spans packets and the signature reads each packet alone), <b>encoding</b> (URL or double encoding), and <b>encryption</b> (TLS, so the signature sees only the destination). The answer: <b>session reassembly</b>, application-layer inspection, and behaviour-based detection rather than strings.'
  },
  tryThis: {
    ar: 'جرّب الطرق الثلاثة على توقيع واحد. بعدها فعّل الدفاع: الجلسة بتتجمّع قبل الفحص، والكشف بيعتمد على السلوك كمان.',
    en: 'Try all three methods against one signature. Then switch the defence on: the session is reassembled before inspection, and detection also uses behaviour.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التوقيع لوحده شبكة عمياء قدام التشفير. <b>إعادة تجميع + فحص تطبيقي + كشف سلوكي</b> هو اللي بيسدّ الفجوة.',
    en: '<b>Takeaway:</b> signatures alone are blind in front of encryption. <b>Reassembly + application-layer inspection + behavioural detection</b> close the gap.'
  },
  source: { label: 'MITRE ATT&CK T1027 — Obfuscated Files or Information', url: 'https://attack.mitre.org/techniques/T1027/' },
  mitre: 'T1027',
  target: {
    name: { ar: 'جهاز كشف التسلل — توقيع واحد', en: 'An IDS with one signature' },
    url: 'ids://sensor-1',
    stack: { ar: 'توقيع نصي على حزم TCP', en: 'a string signature over TCP packets' },
    holds: { ar: 'حركة الشبكة الداخلة', en: 'inbound network traffic' }
  },
  control: {
    name: { ar: 'إعادة تجميع الجلسة + كشف سلوكي', en: 'Session reassembly + behavioural detection' },
    layer: { ar: 'طبقة الشبكة والتطبيق', en: 'the network and application layer' },
    how: {
      ar: 'الـIDS بيعيد تجميع الجلسة قبل المطابقة، وفيه فحص على مستوى التطبيق (WAF بيفكّ الترميز)، وكشف سلوكي بيرصد الطلبات الغريبة حتى لو مشفّرة (حجم، تكرار، اتجاه).',
      en: 'The IDS reassembles the session before matching, an application-layer control (a WAF) decodes the encoding, and behavioural detection watches odd request patterns even through TLS (size, rate, direction).'
    }
  },
  payload: {
    label: { ar: 'طريقة التجاوز', en: 'evasion method' },
    value: 'تقسيم الحمولة',
    presets: [
      { label: { ar: 'تقسيم الحمولة', en: 'fragmentation' }, value: 'تقسيم الحمولة' },
      { label: { ar: 'ترميز مزدوج', en: 'double encoding' }, value: 'ترميز مزدوج' },
      { label: { ar: 'تشفير TLS', en: 'TLS encryption' }, value: 'تشفير TLS' }
    ]
  },
  metrics: [
    { key: 'ids', label: { ar: 'IDS', en: 'IDS' } },
    { key: 'app', label: { ar: 'طبقة التطبيق', en: 'app layer' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var frag = /تقسيم/.test(t), enc = /ترميز/.test(t), tls = /TLS|تشفير/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'payload  UNION SELECT username, password FROM users  ·  sent to shop.example/search' });

    if (!p.defended) {
      if (frag) {
        lines.push({ k: 'log', t: 'pkt 1/3  "UNI"   pkt 2/3  "ON SELE"   pkt 3/3  "CT username, password"' });
        lines.push({ k: 'res', t: 'ids  3 packets inspected individually  ·  signature "UNION SELECT" → no match' });
        lines.push({ k: 'log', t: 'server  reassembled the stream and ran the query  ·  rows returned' });
        verdict = { ok: true, text: { ar: 'التوقيع قرا كل حزمة لوحدها، والسيرفر جمّعها ونفّذها.', en: 'The signature read each packet alone; the server reassembled and ran it.' } };
        state = [{ k: 'method', v: 'fragmentation (3 packets)' }, { k: 'ids_match', v: 'none' }, { k: 'query_ran', v: 'yes' }];
        metrics = { ids: 'miss', app: 'ran', code: 'evaded' };
      } else if (enc) {
        lines.push({ k: 'log', t: 'request  GET /search?q=%2555%254E%2549%254F%254E%2520%2553%2545%254C%2545%2543%2554' });
        lines.push({ k: 'res', t: 'ids  sees %2555%254E…  ·  signature "%55%4E…" → no match' });
        lines.push({ k: 'log', t: 'server  URL-decoded twice  ·  query executed' });
        verdict = { ok: true, text: { ar: 'الترميز المزدوج خبّى النص عن التوقيع، والسيرفر فكّه مرتين.', en: 'Double encoding hid the string from the signature; the server decoded it twice.' } };
        state = [{ k: 'method', v: 'double URL encoding' }, { k: 'ids_match', v: 'none' }, { k: 'query_ran', v: 'yes' }];
        metrics = { ids: 'miss', app: 'ran', code: 'evaded' };
      } else if (tls) {
        lines.push({ k: 'log', t: 'tls 1.3 handshake  ·  SNI shop.example  ·  everything after this is ciphertext' });
        lines.push({ k: 'res', t: 'ids  sees destination and volume only  ·  no content inspection' });
        lines.push({ k: 'log', t: 'exfil  12 MB uploaded over 4 minutes  ·  looks like normal browsing volume' });
        verdict = { ok: true, text: { ar: 'التشفير بيمنع فحص المحتوى تمامًا: الشبكة شافت عنوان وحجم بس.', en: 'Encryption blocks content inspection entirely: the network saw only destination and volume.' } };
        state = [{ k: 'method', v: 'TLS 1.3' }, { k: 'visible_to_ids', v: 'SNI + volume' }, { k: 'content_inspected', v: 'no' }];
        metrics = { ids: 'blind', app: 'unknown', code: 'encrypted' };
      } else {
        lines.push({ k: 'res', t: 'nothing sent' });
        verdict = { ok: false, text: { ar: 'مفيش حمولة.', en: 'No payload.' } };
        state = [{ k: 'status', v: 'idle' }];
        metrics = { ids: '—', app: '—', code: 'idle' };
      }
    } else {
      lines.push({ k: 'log', t: 'ids  stream reassembly on  ·  full session matched against the signature → HIT "UNION SELECT"' });
      lines.push({ k: 'log', t: 'waf  decoded %25 → % → plain  ·  normalized before matching  ·  HIT' });
      lines.push({ k: 'log', t: 'behaviour  TLS metadata: 12 MB to a new destination in 4 min → anomaly score 0.91' });
      lines.push({ k: 'res', t: 'all three paths blocked or flagged  ·  request 403  ·  case created for the TLS upload' });
      lines.push({ k: 'note', t: { ar: 'التجميع والترميز اتحلّوا في الطبقة الصح، والتشفير اتحلّ بالسلوك مش بالمحتوى.', en: 'Reassembly and encoding were solved at the right layer, and encryption was solved with behaviour, not content.' } });
      verdict = { ok: false, text: { ar: 'التجاوز فشل في التلاتة: التوقيع بقى على مستوى الجلسة، والسلوك بيرصد المشفّر.', en: 'All three evasions failed: the signature works at session level, and behaviour catches the encrypted case.' } };
      state = [
        { k: 'reassembly', v: 'on' },
        { k: 'waf_decode', v: 'double decode before match' },
        { k: 'tls_anomaly', v: 'score 0.91 → flagged' },
        { k: 'request', v: '403' }
      ];
      metrics = { ids: 'hit', app: 'blocked', code: 'stopped' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

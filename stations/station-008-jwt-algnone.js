// المحطة 8 — تزوير توكن JWT بخوارزمية none.
// الفكرة: المكتبة بتقرأ alg من التوكن نفسه. لو قبلت none، التوكن بيبقى بدون توقيع
// والصلاحية بقت نصًا كتبه المهاجم. الدفاع: قائمة خوارزميات مسموحة على السيرفر.
SEC.define({
  num: 8, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'JWT: خوارزمية none تعني بلا توقيع', en: 'JWT: the none algorithm means no signature' },
  subtitle: { ar: 'التوكن بيقول للسيرفر إزاي يتحقق منه', en: 'the token tells the server how to check it' },
  card: {
    ar: 'لو الخادم بياخد alg من رأس التوكن، اكتب alg:none واشيل التوقيع، وغيّر role لـ admin — والتوكن يبقى مقبول.',
    en: 'If the server takes alg from the token header, set alg:none, drop the signature and change role to admin, and the token is accepted.'
  },
  fact: {
    ar: 'JWT = رأس + محتوى + توقيع، والرأس فيه alg. القاعدة: الخادم هو اللي يحدد الخوارزمية، مش التوكن. لو الخادم قبل alg=none، أي حد يقدر يكتب توكن بصلاحية admin. وفي نسخة تانية من الثغرة: قبول HS256 مع مفتاح عام معروف.',
    en: 'A JWT is header, payload and signature, and the header names an alg. The rule: the server decides the algorithm, not the token. If the server accepts alg=none, anyone can write an admin token. A related variant accepts HS256 signed with a public key the attacker already has.'
  },
  tryThis: {
    ar: 'شغّل الهجوم: التوكن المزوّر بيعدّي ويرجّع بيانات admin. بعدها فعّل الدفاع: الخادم بيسمح بـ RS256 بس ويرفض أي alg تاني قبل ما يقرأ المحتوى.',
    en: 'Run the attack: the forged token passes and returns admin data. Then switch the defence on: the server allows RS256 only and rejects any other alg before reading the payload.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ما تثقش في التوكن وهو بيوصف نفسه. <b>قائمة خوارزميات مسموحة</b> على السيرفر + تحقق من التوقيع والمدة والجمهور = توكن صعب التزوير.',
    en: '<b>Takeaway:</b> never let a token describe how to verify itself. An <b>algorithm allowlist</b> on the server plus signature, expiry and audience checks make a token hard to forge.'
  },
  source: { label: 'OWASP Cheat Sheet — JSON Web Token for Java (alg:none)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html' },
  mitre: 'T1550.001',
  target: {
    name: { ar: 'متجر نور — واجهة الطلبات', en: 'Noor Shop — orders API' },
    url: 'https://api.shop.example/v1/orders',
    stack: { ar: 'Node 20 + jsonwebtoken، alg مقروء من الرأس', en: 'Node 20 + jsonwebtoken, alg read from the header' },
    holds: { ar: 'طلبات كل العملاء وأرقام بطاقات مقنّعة', en: 'every customer order and masked card numbers' }
  },
  control: {
    name: { ar: 'قائمة خوارزميات مسموحة + تحقق كامل', en: 'Algorithm allowlist + full verification' },
    layer: { ar: 'طبقة المصادقة', en: 'the authentication layer' },
    how: {
      ar: 'التحقق بـ algorithms:[\'RS256\'] فقط، والتوقيع يتفحص بالمفتاح العام، ومعاه فحص exp وaud. أي توكن بيقول alg تاني بيترفض قبل قراءة المحتوى.',
      en: 'Verification runs with algorithms:[\'RS256\'] only, checks the signature against the public key, and validates exp and aud. A token claiming another alg is rejected before its payload is read.'
    }
  },
  payload: {
    label: { ar: 'رأس التوكن (alg)', en: 'token header (alg)' },
    value: '{"alg":"none","typ":"JWT"}',
    presets: [
      { label: 'alg=none', value: '{"alg":"none","typ":"JWT"}' },
      { label: { ar: 'alg=HS256 (مفتاح عام)', en: 'alg=HS256 (public key)' }, value: '{"alg":"HS256","typ":"JWT"}' },
      { label: { ar: 'alg=RS256 (الأصلي)', en: 'alg=RS256 (the real one)' }, value: '{"alg":"RS256","typ":"JWT"}' }
    ]
  },
  metrics: [
    { key: 'alg', label: { ar: 'الخوارزمية المقبولة', en: 'alg accepted' } },
    { key: 'role', label: { ar: 'الصلاحية', en: 'role' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var hdr = (p.payload || '').trim();
    var isNone = /"alg"\s*:\s*"none"/i.test(hdr);
    var isHS = /"alg"\s*:\s*"HS256"/i.test(hdr);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /v1/orders HTTP/1.1  Authorization: Bearer eyJ' + (isNone ? 'hbGciOiJub25lIiwidHlwIjoiSldUIn0' : 'hbGciOiJIUzI1NiJ9') + '.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0.' + (isNone ? '' : 'Zm9yZ2Vk') });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'jwt.verify(header=' + hdr + ', signature=' + (isNone ? 'MISSING' : 'attacker-key') + ')' });
      if (isNone) {
        lines.push({ k: 'log', t: 'jwt  alg=none → token accepted with no signature (the old config never forbade it)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  1,284 orders across 312 customers' });
        lines.push({ k: 'state', t: 'claims = { sub:"1", role:"admin", exp: 9999999999 }' });
        lines.push({ k: 'note', t: { ar: 'التوكن ما اتوقّعش أصلًا. الخادم قرأ اللي المهاجم كتبه وصدّقه.', en: 'The token was never signed. The server read what the attacker wrote and believed it.' } });
        verdict = { ok: true, text: { ar: 'التوكن المزوّر اتقبل: صلاحية admin على كل طلبات العملاء.', en: 'The forged token was accepted: admin over every customer order.' } };
        state = [
          { k: 'header', v: '{"alg":"none","typ":"JWT"}' },
          { k: 'payload', v: '{"sub":"1","role":"admin","exp":9999999999}' },
          { k: 'signature', v: '(empty)' },
          { k: 'server_check', v: 'alg taken from the header → no signature required' },
          { k: 'access', v: 'GET /v1/orders → 1,284 rows' }
        ];
        metrics = { alg: 'none', role: 'admin', code: '200' };
      } else if (isHS) {
        lines.push({ k: 'log', t: 'jwt  alg=HS256 with the published public key as the shared secret (key confusion)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  admin data' });
        lines.push({ k: 'note', t: { ar: 'المفتاح العام معروف للجميع: لو الخادم قبله كمفتاح توقيع HS256، أي حد يقدر يوقّع.', en: 'The public key is public: if the server accepts it as an HS256 signing key, anyone can sign.' } });
        verdict = { ok: true, text: { ar: 'الخادم قبل HS256 بمفتاح عام منشور، فالتوقيع المزوّر عدّى.', en: 'The server accepted HS256 with a published public key, so the forged signature passed.' } };
        state = [
          { k: 'header', v: '{"alg":"HS256","typ":"JWT"}' },
          { k: 'hmac_key', v: 'public.pem (published at /.well-known/jwks.json)' },
          { k: 'access', v: 'GET /v1/orders → 200' }
        ];
        metrics = { alg: 'HS256', role: 'admin', code: '200' };
      } else {
        lines.push({ k: 'log', t: 'jwt  alg=RS256 with an invalid signature' });
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  invalid signature' });
        verdict = { ok: false, text: { ar: 'توقيع غير صالح: التوكن اترفض. جرّب none أو HS256.', en: 'Invalid signature: the token was refused. Try none or HS256.' } };
        state = [{ k: 'error', v: 'invalid signature' }];
        metrics = { alg: 'RS256', role: '—', code: '401' };
      }
    } else {
      lines.push({ k: 'log', t: 'jwt.verify(header=' + hdr + ', algorithms=["RS256"], key=public.pem)' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized' });
      lines.push({ k: 'res', t: '{"error":"invalid_token","detail":"alg not allowed"}' });
      lines.push({ k: 'log', t: 'auth.warn  token rejected alg=' + (isNone ? 'none' : isHS ? 'HS256' : 'RS256') + ' ip=203.0.113.44' });
      lines.push({ k: 'note', t: { ar: 'الرفض حصل قبل قراءة المحتوى: الخوارزمية جزء من قرار الخادم مش من رأس المرسل.', en: 'The refusal happened before reading the payload: the algorithm is the server\'s decision, not the sender\'s header.' } });
      verdict = { ok: false, text: { ar: 'الخادم بيفحص التوقيع بـ RS256 فقط، فأي alg تاني يترفض فورًا.', en: 'The server verifies with RS256 only, so any other alg is refused immediately.' } };
      state = [
        { k: 'allowed_algs', v: '["RS256"]' },
        { k: 'received_alg', v: isNone ? 'none' : isHS ? 'HS256' : 'RS256' },
        { k: 'signature', v: 'not checked — alg refused first' },
        { k: 'response', v: '401 invalid_token (alg not allowed)' }
      ];
      metrics = { alg: 'RS256', role: '—', code: '401' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

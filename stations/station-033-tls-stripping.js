// المحطة 33 — تجريد TLS: تنزيل الاتصال لنسخة قابلة للكسر.
// الفكرة: لو الموقع بيقبل HTTP أو نسخة قديمة من TLS، الوسيط يقدر ينزّل الاتصال ويقراه.
// الدفاع: HSTS مع preload، TLS 1.2+ فقط بمجموعات حديثة، وإعادة توجيه دائم من HTTP.
SEC.define({
  num: 33, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'تجريد TLS: الاتصال المشفّر بيبقى مكشوفًا', en: 'TLS stripping: the encrypted connection turns readable' },
  subtitle: { ar: 'https اللي بيتحوّل http', en: 'the https that becomes http' },
  card: {
    ar: 'المستخدم بيكتب العنوان بدون https، والوسيط بيحوّله لـHTTP ويقرا كل حاجة. حتى لو الموقع بيدعم TLS 1.3، أول طلب كان مكشوفًا.',
    en: 'The user types the address without https, the intermediary rewrites it to HTTP and reads everything. Even if the site supports TLS 1.3, the first request was exposed.'
  },
  fact: {
    ar: 'الموقع اللي بيقبل HTTP عنده لحظة قبل التشفير: الطلب الأول، والكوكي الأول، وأي إعادة توجيه. الوسيط بيستغل اللحظة دي (SSL stripping) وبيقدّم للمستخدم نسخة HTTP. الحلول: <b>HSTS</b> (المتصفح ما يقبلش HTTP بعد أول زيارة) و<b>preload</b> (من أول زيارة أصلًا) و<b>TLS 1.2+ فقط</b>.',
    en: 'A site that accepts HTTP has a moment before encryption: the first request, the first cookie, the redirect. An intermediary exploits that moment (SSL stripping) and hands the user an HTTP copy. The fixes: <b>HSTS</b> (the browser refuses HTTP after the first visit), <b>preload</b> (from the very first visit) and <b>TLS 1.2+ only</b>.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف الكوكي والطلب في صورة مقروءة. بعدها فعّل الدفاع: HSTS مع preload بيمنع HTTP من الأساس، والموقع ما بيقبلش غير TLS 1.2+.',
    en: 'Run the attack and read the cookie and request in plain text. Then switch the defence on: HSTS with preload blocks HTTP outright, and the site accepts only TLS 1.2 and above.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التشفير بيبدأ من أول بايت. <b>HSTS + preload</b> + <b>إعادة توجيه دائم</b> + <b>TLS 1.2+ فقط</b>. من غيرها، أول طلب دايمًا هو الحلقة الأضعف.',
    en: '<b>Takeaway:</b> encryption starts at the first byte. <b>HSTS with preload</b>, a <b>permanent redirect</b> and <b>TLS 1.2+ only</b>; without them the first request is always the weak link.'
  },
  source: { label: 'OWASP Cheat Sheet — Transport Layer Security', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html' },
  mitre: 'T1557',
  target: {
    name: { ar: 'موقع البنك — نقطة الدخول', en: 'Bank site — entry point' },
    url: 'http://bank.example/',
    stack: { ar: 'بيقبل HTTP، TLS 1.0 مسموح، بدون HSTS', en: 'accepts HTTP, TLS 1.0 allowed, no HSTS' },
    holds: { ar: 'كوكي الجلسة وأول طلب فيه بيانات الدخول', en: 'the session cookie and the first request with credentials' }
  },
  control: {
    name: { ar: 'HSTS + preload + TLS 1.2+', en: 'HSTS + preload + TLS 1.2+' },
    layer: { ar: 'طبقة النقل', en: 'the transport layer' },
    how: {
      ar: '<code>Strict-Transport-Security: max-age=31536000; includeSubDomains; preload</code> بيمنع المتصفح من قبول HTTP. والموقع بيقبل TLS 1.2 و1.3 فقط بمجموعات حديثة، وكل طلب HTTP بيرجع 301 دائمًا.',
      en: '<code>Strict-Transport-Security: max-age=31536000; includeSubDomains; preload</code> stops the browser accepting HTTP. The site accepts only TLS 1.2 and 1.3 with modern suites, and every HTTP request gets a permanent 301.'
    }
  },
  payload: {
    label: { ar: 'الطلب الأول', en: 'the first request' },
    value: 'GET http://bank.example/login',
    presets: [
      { label: { ar: 'طلب بدون https', en: 'a request without https' }, value: 'GET http://bank.example/login' },
      { label: { ar: 'تنزيل النسخة', en: 'downgrade' }, value: 'TLS downgrade → TLSv1.0 / RC4' },
      { label: { ar: 'طلب سليم', en: 'a proper request' }, value: 'GET https://bank.example/login' }
    ]
  },
  metrics: [
    { key: 'plain', label: { ar: 'بايت مقروءة', en: 'bytes readable' } },
    { key: 'ver', label: { ar: 'نسخة TLS', en: 'TLS version' } },
    { key: 'sts', label: { ar: 'HSTS', en: 'HSTS' } }
  ],
  run: function (p) {
    var req = (p.payload || '').trim();
    var http = /^GET http:/i.test(req) || /downgrade/i.test(req);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: req });

    if (!p.defended) {
      if (http) {
        lines.push({ k: 'log', t: 'proxy  intercepted plain HTTP on port 80' });
        lines.push({ k: 'log', t: 'proxy  forwarded to client as HTTP (no redirect kept, no HSTS header)' });
        lines.push({ k: 'res', t: 'POST /login  user=m.salem&pass=Winter2026!  Cookie: sid=8f21c9…' });
        lines.push({ k: 'log', t: 'proxy  credentials and session cookie captured in plaintext' });
        lines.push({ k: 'note', t: { ar: 'الموقع نفسه محمي بـTLS، لكن أول طلب مش. الوسيط قرا الكوكي وبعده بقى عنده جلسة كاملة.', en: 'The site itself is protected with TLS, but the first request was not. The intermediary read the cookie and now holds a full session.' } });
        verdict = { ok: true, text: { ar: 'الطلب الأول مكشوف: كلمة السر والكوكي مقروءة.', en: 'The first request was exposed: password and cookie in clear text.' } };
        state = [
          { k: 'scheme', v: 'http (no redirect, no HSTS)' },
          { k: 'captured', v: 'credentials + session cookie' },
          { k: 'tls_version', v: 'not negotiated' },
          { k: 'hsts', v: 'absent' }
        ];
        metrics = { plain: '318', ver: '—', sts: '✘' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  TLSv1.2 established' });
        verdict = { ok: false, text: { ar: 'طلب https مباشر: مفيش اعتراض.', en: 'A direct https request: nothing intercepted.' } };
        state = [{ k: 'tls_version', v: 'TLSv1.2' }];
        metrics = { plain: '0', ver: '1.2', sts: '✘' };
      }
    } else {
      lines.push({ k: 'log', t: 'edge  port 80 → 301 https://bank.example/  ·  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' });
      lines.push({ k: 'log', t: 'edge  tls min=1.2  ciphers=TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384  tls1.0/1.1 disabled' });
      lines.push({ k: 'res', t: 'HTTP/1.1 301 Moved Permanently  →  https://bank.example/login' });
      lines.push({ k: 'log', t: 'proxy  attempt to serve HTTP downgrade → browser refuses (preloaded HSTS)' });
      lines.push({ k: 'note', t: { ar: 'المتصفح ما قبلش HTTP من الأساس: الاسم في قائمة preload. فالوسيط ما لقاش لحظة يشتغل فيها.', en: 'The browser refused HTTP at the start: the name is on the preload list. The intermediary found no window to work in.' } });
      verdict = { ok: false, text: { ar: 'مفيش نافذة اعتراض: HSTS من أول زيارة، وTLS حديث فقط.', en: 'No interception window: HSTS from the first visit, modern TLS only.' } };
      state = [
        { k: 'hsts', v: 'max-age=31536000; includeSubDomains; preload' },
        { k: 'redirect', v: '301 (permanent)' },
        { k: 'tls_min', v: '1.2 (1.0/1.1 disabled)' },
        { k: 'captured', v: 'nothing' }
      ];
      metrics = { plain: '0', ver: '1.3', sts: '✔' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

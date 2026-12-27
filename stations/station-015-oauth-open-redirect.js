// المحطة 15 — تحويل مفتوح في OAuth: كود التفويض بيروح للمهاجم.
// الفكرة: الخادم بيقبل أي redirect_uri، فالمهاجم يخلي صفحة التفويض ترجّع الكود لعنده.
// الدفاع: مطابقة تامة لعنوان مسجّل مسبقًا + PKCE + state.
SEC.define({
  num: 15, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'OAuth: كود التفويض بيروح لعنوان المهاجم', en: 'OAuth: the authorization code goes to the attacker' },
  subtitle: { ar: 'redirect_uri غير مُقيَّد', en: 'an unconstrained redirect_uri' },
  card: {
    ar: 'لو خادم التفويض بيقبل أي redirect_uri، تقدر تخلّي الضحية يوافق على تطبيق، والكود يرجع لك — وبعدها تدخل حسابه.',
    en: 'If the authorization server accepts any redirect_uri, you can make the victim approve the app, have the code come back to you, and then sign in as them.'
  },
  fact: {
    ar: 'الـ<code>redirect_uri</code> هو عنوان الرجوع بعد الموافقة، ومعه كود التفويض. لو الخادم بيطابق بالبداية (prefix) أو بأي شكل غير تام، <code>https://shop.example.evil.example/cb</code> بيعدّي. الكود بعدها بيتبدّل بتوكن، والتوكن بيفتح حساب الضحية.',
    en: 'The <code>redirect_uri</code> is where the code returns after consent. If the server matches by prefix or anything less than exact, <code>https://shop.example.evil.example/cb</code> passes. The code is then exchanged for a token, and the token opens the victim\'s account.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف كود التفويض راجع لعنوان المهاجم. بعدها فعّل الدفاع: الخادم بيطابق العنوان المسجّل بالحرف، وPKCE بيمنع استخدام الكود حتى لو اتسرّب.',
    en: 'Run the payload and watch the authorization code come back to the attacker\'s address. Then switch the defence on: the server matches the registered URI exactly, and PKCE makes the code useless even if it leaks.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> <code>redirect_uri</code> لازم يكون <b>مطابقة تامة</b> لعنوان مسجّل، مش بحث أو بداية. و<b>PKCE</b> بيضمن إن الكود ما ينفعش لغير اللي بدأ الطلب.',
    en: '<b>Takeaway:</b> <code>redirect_uri</code> must be an <b>exact match</b> against a registered value, not a search or a prefix. <b>PKCE</b> then makes the code unusable to anyone but the client that started the flow.'
  },
  source: { label: 'OWASP Cheat Sheet — OAuth 2.0 (redirect_uri, PKCE)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html' },
  mitre: 'T1528',
  target: {
    name: { ar: 'حساب نور — خادم التفويض', en: 'Noor Account — authorization server' },
    url: 'https://accounts.example/oauth/authorize?client_id=shop&response_type=code&redirect_uri=',
    stack: { ar: 'خادم OAuth 2.0 بيطابق العنوان بالبداية (prefix)', en: 'an OAuth 2.0 server matching the URI by prefix' },
    holds: { ar: 'كود التفويض اللي بيتحول لتوكن على حساب المستخدم', en: 'the authorization code that becomes a token on the user account' }
  },
  control: {
    name: { ar: 'مطابقة تامة للعنوان المسجّل + PKCE', en: 'Exact registered redirect URI + PKCE' },
    layer: { ar: 'طبقة التفويض', en: 'the authorization layer' },
    how: {
      ar: 'العنوان بيتقارن بالحرف مع قيمة مسجّلة عند إنشاء التطبيق (<code>https://shop.example/cb</code> فقط). وPKCE بيضيف <code>code_challenge</code> وقت الطلب و<code>code_verifier</code> وقت التبديل، فالكود المسروق ما ينفعش.',
      en: 'The URI is compared character for character with a value registered when the client was created (only <code>https://shop.example/cb</code>). PKCE adds a <code>code_challenge</code> at request time and a <code>code_verifier</code> at exchange time, so a stolen code is useless.'
    }
  },
  payload: {
    label: { ar: 'عنوان الرجوع redirect_uri', en: 'the redirect_uri' },
    value: 'https://shop.example.evil.example/cb',
    presets: [
      { label: { ar: 'نطاق فرعي مزيّف', en: 'look-alike subdomain' }, value: 'https://shop.example.evil.example/cb' },
      { label: { ar: 'عنوان تاني', en: 'a different host' }, value: 'https://evil.example/cb' },
      { label: { ar: 'العنوان المسجّل', en: 'the registered URI' }, value: 'https://shop.example/cb' }
    ]
  },
  metrics: [
    { key: 'code', label: { ar: 'كود التفويض', en: 'auth code' } },
    { key: 'to', label: { ar: 'الوجهة', en: 'destination' } },
    { key: 'resp', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var uri = (p.payload || '').trim();
    var exact = uri === 'https://shop.example/cb';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /oauth/authorize?client_id=shop&response_type=code&scope=profile%20payments' });
    lines.push({ k: 'req', t: 'redirect_uri=' + encodeURIComponent(uri) });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'oauth  registered=["https://shop.example/cb"]  check=startsWith(redirect_uri, registered)' });
      if (!exact) {
        lines.push({ k: 'log', t: 'oauth  prefix match PASSED (registered value is a prefix of the requested URI)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  Location: ' + uri + '?code=Nz8xQm…' });
        lines.push({ k: 'log', t: 'consent  user sara@example approved client "shop" (scope: profile, payments)' });
        lines.push({ k: 'log', t: 'attacker  POST /oauth/token  code=Nz8xQm…  →  access_token granted' });
        lines.push({ k: 'note', t: { ar: 'الضحية وافق على تطبيق شرعي، والكود خرج لعنوان المهاجم لأن المطابقة بالبداية قبلت النطاق المزيّف.', en: 'The victim approved a legitimate client, and the code left for the attacker\'s address because prefix matching accepted the look-alike domain.' } });
        verdict = { ok: true, text: { ar: 'كود التفويض وصل للمهاجم، واتحوّل لتوكن على حساب الضحية.', en: 'The authorization code reached the attacker and was exchanged for a token on the victim account.' } };
        state = [
          { k: 'registered', v: 'https://shop.example/cb' },
          { k: 'requested', v: uri },
          { k: 'match_rule', v: 'startsWith → PASSED' },
          { k: 'code', v: 'Nz8xQm… (single use, 60 s)' },
          { k: 'token', v: 'scope=profile payments (account takeover)' }
        ];
        metrics = { code: 'Nz8xQm…', to: uri.replace('https://', '').split('/')[0], resp: '302' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  Location: https://shop.example/cb?code=Nz8xQm…' });
        lines.push({ k: 'note', t: { ar: 'العنوان الصحيح: الكود رجع للتطبيق الشرعي. الهجوم محتاج عنوانًا تاني.', en: 'The correct URI: the code returned to the legitimate client. An attack needs a different address.' } });
        verdict = { ok: false, text: { ar: 'عنوان مطابق: سلوك سليم.', en: 'A matching URI: correct behaviour.' } };
        state = [{ k: 'requested', v: uri }, { k: 'match_rule', v: 'startsWith → PASSED (legitimately)' }];
        metrics = { code: 'Nz8xQm…', to: 'shop.example', resp: '302' };
      }
    } else {
      lines.push({ k: 'log', t: 'oauth  registered=["https://shop.example/cb"]  check=exact string equality' });
      if (!exact) {
        lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"invalid_request","error_description":"redirect_uri mismatch"}' });
        lines.push({ k: 'log', t: 'oauth.warn redirect_uri rejected client=shop ip=203.0.113.44' });
        lines.push({ k: 'note', t: { ar: 'المقارنة بالحرف رفضت العنوان. ولو العنوان كان مسجّلًا وسُرّب الكود، PKCE بيمنعه من التبديل بدون الـcode_verifier.', en: 'Character-by-character comparison refused the URI. And if a registered URI leaked a code, PKCE blocks the exchange without the code_verifier.' } });
        verdict = { ok: false, text: { ar: 'العنوان مش مطابق للمسجّل: مفيش كود خرج.', en: 'The URI does not match the registered value: no code left.' } };
        state = [
          { k: 'registered', v: 'https://shop.example/cb' },
          { k: 'requested', v: uri },
          { k: 'match_rule', v: 'exact equality → FAILED' },
          { k: 'pkce', v: 'S256 required at /oauth/token' },
          { k: 'response', v: '400 invalid_request' }
        ];
        metrics = { code: '—', to: '—', resp: '400' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 302 Found  →  Location: https://shop.example/cb?code=Nz8xQm…&state=c1f9' });
        lines.push({ k: 'log', t: 'pkce  code_challenge=S256(…), verifier required at exchange' });
        verdict = { ok: false, text: { ar: 'عنوان مطابق تمامًا: التفويض شغّال بأمان، وPKCE بيحمي الكود.', en: 'An exact match: authorization works safely, and PKCE protects the code.' } };
        state = [{ k: 'match_rule', v: 'exact equality → PASSED' }, { k: 'pkce', v: 'S256' }, { k: 'state', v: 'c1f9 (CSRF binding)' }];
        metrics = { code: 'Nz8xQm…', to: 'shop.example', resp: '302' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

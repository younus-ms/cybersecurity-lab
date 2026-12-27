// المحطة 12 — SSRF: الخادم بيطلب نيابةً عنك، فتقرأ ميتاداتا السحابة.
// الفكرة: ميزة «استيراد صورة من رابط» بتخلي الخادم يعمل طلب لأي عنوان، بما فيه عنوان
// الميتاداتا الداخلي 169.254.169.254 اللي بيرجّع مفاتيح الدور السحابي.
// الدفاع: قائمة وجهات مسموحة + منع النطاقات الخاصة والمحلية + IMDSv2.
SEC.define({
  num: 12, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'SSRF: الخادم بيقرأ مفاتيح السحابة بدالك', en: 'SSRF: the server reads your cloud keys for you' },
  subtitle: { ar: '169.254.169.254', en: '169.254.169.254' },
  card: {
    ar: 'خانة «استورد صورة من رابط» بتخلي الخادم يطلب أي عنوان. لو طلبت عنوان الميتاداتا الداخلي، بيرجّع مفاتيح الدور السحابي — والخادم بيجيبها لك.',
    en: 'An "import an image from a URL" box makes the server request any address. Ask for the internal metadata address and it returns the cloud role credentials, and the server fetches them for you.'
  },
  fact: {
    ar: 'الخادم بيعمل <code>fetch(url)</code> على السيرفر مش في المتصفح، فالحواجز اللي على جهازك ما بتشتغلش. عنوان <code>169.254.169.254</code> محجوز للميتاداتا في معظم السحابات وبيقدّم مفاتيح الدور. أي ميزة بتجيب رابط من المستخدم = قناة لقراءة الشبكة الداخلية.',
    en: 'The server runs <code>fetch(url)</code> on itself, not in your browser, so the barriers on your machine do not apply. The address <code>169.254.169.254</code> is reserved for instance metadata on most clouds and hands out role credentials. Any feature that fetches a user-supplied URL is a channel into the internal network.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف المفاتيح في الرد. بعدها فعّل الدفاع: الطلب بيترفض لأن الوجهة مش في القائمة المسموحة، والميتاداتا نفسها بترفض أي طلب بدون توكن IMDSv2.',
    en: 'Run the payload and read the credentials in the response. Then switch the defence on: the request is refused because the destination is not on the allowlist, and the metadata service itself refuses anything without an IMDSv2 token.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ما تسيبش الخادم يطلب عنوانًا كتبه مستخدم. <b>قائمة وجهات مسموحة</b> (اسم نطاق محدد) + منع <code>169.254.0.0/16</code> والنطاقات الخاصة + <b>IMDSv2</b> اللي بيطلب توكن أولًا.',
    en: '<b>Takeaway:</b> never let the server fetch a user-written address. Use an <b>allowlist of destinations</b> (named domains), block <code>169.254.0.0/16</code> and private ranges, and turn on <b>IMDSv2</b>, which requires a token first.'
  },
  source: { label: 'OWASP Top 10:2021 — A10 Server-Side Request Forgery', url: 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/' },
  mitre: 'T1552.005',
  target: {
    name: { ar: 'متجر نور — استيراد صورة من رابط', en: 'Noor Shop — import an image from a URL' },
    url: 'https://shop.example/admin/import?url=',
    stack: { ar: 'Node 20 على مثيل سحابي بدور S3 للصور', en: 'Node 20 on a cloud instance with an S3 role for images' },
    holds: { ar: 'مفاتيح الدور السحابي على عنوان الميتاداتا الداخلي', en: 'cloud role credentials on the internal metadata address' }
  },
  control: {
    name: { ar: 'قائمة وجهات مسموحة + منع النطاقات الداخلية + IMDSv2', en: 'Destination allowlist + internal-range block + IMDSv2' },
    layer: { ar: 'طبقة الخروج من الشبكة', en: 'the egress layer' },
    how: {
      ar: 'الخادم بيقبل أسماء نطاقات من قائمة ثابتة (مثل <code>images.partner.example</code>)، وبيحلّ الاسم ويتأكد إن العنوان الناتج مش في نطاق خاص أو محلي، وبيستخدم IMDSv2 اللي محتاج توكن من داخل المثيل نفسه.',
      en: 'The server accepts hostnames from a fixed list (such as <code>images.partner.example</code>), resolves them and checks the resulting address is not private or link-local, and uses IMDSv2, which needs a token minted inside the instance.'
    }
  },
  payload: {
    label: { ar: 'الرابط المطلوب', en: 'the URL to fetch' },
    value: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role',
    presets: [
      { label: { ar: 'ميتاداتا', en: 'metadata' }, value: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role' },
      { label: { ar: 'خدمة داخلية', en: 'an internal service' }, value: 'http://10.0.3.12:8080/admin' },
      { label: { ar: 'رابط سليم', en: 'a valid URL' }, value: 'https://images.partner.example/a.jpg' }
    ]
  },
  metrics: [
    { key: 'keys', label: { ar: 'مفاتيح ظهرت', en: 'credentials exposed' } },
    { key: 'host', label: { ar: 'الوجهة', en: 'destination' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var url = (p.payload || '').trim();
    var meta = /169\.254\.169\.254/.test(url);
    var internal = /10\.|192\.168\.|127\.0\.0\.1|172\.(1[6-9]|2[0-9]|3[01])\./.test(url);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /admin/import  Host: shop.example' });
    lines.push({ k: 'req', t: 'url=' + encodeURIComponent(url) });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'server  fetch("' + url + '")  — from 10.0.3.12 (the instance itself)' });
      if (meta) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: '{"Code":"Success","AccessKeyId":"ASIA3KQ7X2N5B9L4","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG","Token":"IQoJb3JpZ2luX2Vj…","Expiration":"2026-12-26T11:00:00Z"}' });
        lines.push({ k: 'log', t: 'http 200  bytes=1,106  target=169.254.169.254  role=app-role' });
        lines.push({ k: 'note', t: { ar: 'الخادم قرأ عنوانًا داخليًا ما كانش المفروض يوصله، ورجّع المفاتيح في رد الصفحة.', en: 'The server read an internal address it should never reach, and returned the credentials in the page response.' } });
        verdict = { ok: true, text: { ar: 'مفاتيح الدور السحابي ظهرت: AccessKeyId وSecretAccessKey وToken صالح 12 ساعة.', en: 'The cloud role credentials came back: AccessKeyId, SecretAccessKey and a token valid for 12 hours.' } };
        state = [
          { k: 'requested', v: url },
          { k: 'resolved', v: '169.254.169.254 (link-local, metadata)' },
          { k: 'role', v: 'app-role → s3:GetObject, s3:PutObject' },
          { k: 'exposed', v: 'AccessKeyId, SecretAccessKey, SessionToken' },
          { k: 'valid_until', v: '2026-12-26T11:00:00Z' }
        ];
        metrics = { keys: '3', host: '169.254.169.254', code: '200' };
      } else if (internal) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"service":"admin","users":["root","ops"],"version":"2.4.1"}' });
        lines.push({ k: 'log', t: 'http 200  target=' + url.replace(/^https?:\/\//, '').split('/')[0] });
        lines.push({ k: 'note', t: { ar: 'حتى بدون مفاتيح: أي خدمة داخلية بترد على الخادم بقت مقروءة من برّه.', en: 'Even without credentials: any internal service that answers the server is now readable from outside.' } });
        verdict = { ok: true, text: { ar: 'خدمة داخلية اتقرأت من خلال الخادم.', en: 'An internal service was read through the server.' } };
        state = [{ k: 'requested', v: url }, { k: 'reach', v: 'private network (10.0.3.0/24)' }];
        metrics = { keys: '0', host: url.split('/')[2] || '—', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  image/jpeg  (72,410 bytes)' });
        lines.push({ k: 'note', t: { ar: 'الاستخدام الطبيعي: صورة من نطاق شريك. الخطر بيبدأ لما الوجهة تبقى عنوانًا داخليًا.', en: 'The intended use: an image from a partner domain. The danger starts when the destination is an internal address.' } });
        verdict = { ok: false, text: { ar: 'رابط عادي: الخادم جاب صورة.', en: 'An ordinary URL: the server fetched an image.' } };
        state = [{ k: 'requested', v: url }, { k: 'bytes', v: '72,410' }];
        metrics = { keys: '0', host: 'images.partner.example', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'app  parse(url) → host, resolve(host) → 169.254.169.254' });
      lines.push({ k: 'log', t: 'egress  deny: 169.254.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8' });
      lines.push({ k: 'res', t: 'HTTP/1.1 403 Forbidden  ·  {"error":"destination_not_allowed"}' });
      if (meta) {
        lines.push({ k: 'log', t: 'imds  GET /latest/meta-data/… without X-aws-ec2-metadata-token → 401 Unauthorized' });
      }
      lines.push({ k: 'note', t: { ar: 'طبقتين: القائمة المسموحة رفضت الوجهة، والميتاداتا نفسها بترفض أي طلب بدون توكن IMDSv2.', en: 'Two layers: the allowlist refused the destination, and the metadata service itself refuses any request without an IMDSv2 token.' } });
      verdict = { ok: false, text: { ar: 'الوجهة مرفوضة، والميتاداتا محتاجة توكن من داخل المثيل — مفيش مفاتيح.', en: 'The destination is refused, and metadata needs a token from inside the instance: no credentials.' } };
      state = [
        { k: 'allowlist', v: 'images.partner.example, cdn.partner.example' },
        { k: 'resolved', v: meta ? '169.254.169.254 → DENIED (link-local)' : internal ? 'private range → DENIED' : 'allowed' },
        { k: 'imds', v: 'v2 only (X-aws-ec2-metadata-token required)' },
        { k: 'response', v: meta || internal ? '403 destination_not_allowed' : '200 image' }
      ];
      metrics = { keys: '0', host: meta ? '169.254.169.254' : internal ? 'private' : 'partner', code: (meta || internal) ? '403' : '200' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

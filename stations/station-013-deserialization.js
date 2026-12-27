// المحطة 13 — إزالة تسلسل غير آمن: كوكي الجلسة بيتحوّل لكود.
// الفكرة: التطبيق بيفكّ تسلسل (deserialize) كوكي جاي من المستخدم. لو الكائن بيسمح
// باستدعاء دالة عند الفك (pickle في بايثون، أو سلسلة gadgets في جافا)، الكوكي بقت تنفيذ كود.
// الدفاع: ما تفكّش تسلسل بيانات غير موثوقة — بيانات موقّعة (JSON + HMAC) أو جلسة على السيرفر.
SEC.define({
  num: 13, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'إزالة التسلسل: كوكي الجلسة بيصبح أمرًا', en: 'Deserialization: the session cookie becomes a command' },
  subtitle: { ar: 'بيانات «موثوقة» جاية من المتصفح', en: '"trusted" data arriving from the browser' },
  card: {
    ar: 'الجلسة متخزّنة ككائن Python مُسلسَل في الكوكي. الفك بيرجّع كائنًا، ولو الكائن بيستدعي دالة عند الفك، فأنت بتنفّذ كودًا بصلاحية الخادم.',
    en: 'The session is stored as a pickled Python object in the cookie. Unpickling builds an object, and if that object runs a callable on load, you execute code as the server.'
  },
  fact: {
    ar: '<code>pickle.loads(cookie)</code> مش بيفك بيانات فقط: بيبني كائنات، وبينادي دوال لو الكائن بيعرّف <code>__reduce__</code>. الحمولة <code>cos\\nsystem\\n(S\'id\'…</code> معناها: «نفّذ os.system(\'id\') وقت الفك». جافا عندها نفس الفكرة بسلاسل gadgets، وPHP بـ<code>__wakeup</code>.',
    en: '<code>pickle.loads(cookie)</code> does not just decode data: it builds objects and calls functions when an object defines <code>__reduce__</code>. The payload <code>cos\\nsystem\\n(S\'id\'…</code> means "run os.system(\'id\') at load time". Java has the same idea through gadget chains, and PHP through <code>__wakeup</code>.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف الأمر اتنفّذ بمجرد قراءة الكوكي — قبل أي تحقق من الجلسة. بعدها فعّل الدفاع: الجلسة بقت JSON موقّع بـHMAC، والتوقيع بيتفحص قبل أي تفسير للبيانات.',
    en: 'Run the payload and watch the command run the moment the cookie is read, before any session check. Then switch the defence on: the session becomes HMAC-signed JSON, and the signature is checked before anything is parsed.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> «فك التسلسل» = تنفيذ ضمني. قاعدة واحدة: <b>ما تفكّش تسلسل بيانات جاية من المستخدم</b>. استخدم JSON مع توقيع HMAC، أو خزّن الجلسة على السيرفر بمفتاح عشوائي.',
    en: '<b>Takeaway:</b> deserialization is implicit execution. One rule: <b>never deserialize data that came from the user</b>. Use JSON with an HMAC signature, or keep the session server-side behind a random key.'
  },
  source: { label: 'OWASP Cheat Sheet — Deserialization', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html' },
  mitre: 'T1059.006',
  target: {
    name: { ar: 'متجر نور — ملف الحساب', en: 'Noor Shop — account profile' },
    url: 'https://shop.example/profile',
    stack: { ar: 'Flask + Python 3.12، الجلسة pickle في كوكي base64', en: 'Flask + Python 3.12, session is a pickled base64 cookie' },
    holds: { ar: 'بيانات الحساب ومفتاح التطبيق على نفس الخادم', en: 'account data, with the app secret on the same host' }
  },
  control: {
    name: { ar: 'JSON موقّع (HMAC) بدل pickle', en: 'Signed JSON (HMAC) instead of pickle' },
    layer: { ar: 'طبقة الجلسة', en: 'the session layer' },
    how: {
      ar: 'الجلسة بقت <code>base64(json).hmac_sha256(secret)</code>. الخادم بيتحقق من التوقيع الأول؛ لو اتغيّر أي بايت بيرفض الجلسة كاملة قبل ما يقرأ محتواها. وفيه كمان خيار أقوى: جلسة على السيرفر بمفتاح عشوائي.',
      en: 'The session becomes <code>base64(json).hmac_sha256(secret)</code>. The server verifies the signature first; one changed byte rejects the whole session before its content is read. A stronger option is a server-side session behind a random key.'
    }
  },
  payload: {
    label: { ar: 'كوكي الجلسة', en: 'the session cookie' },
    value: "cos\nsystem\n(S'id'\ntR.",
    presets: [
      { label: { ar: 'تنفيذ id', en: 'run id' }, value: "cos\nsystem\n(S'id'\ntR." },
      { label: { ar: 'قراءة ملف', en: 'read a file' }, value: "cos\nsystem\n(S'cat /etc/passwd'\ntR." },
      { label: { ar: 'كوكي سليم', en: 'a valid cookie' }, value: '{"user":"sara","role":"customer"}' }
    ]
  },
  metrics: [
    { key: 'exec', label: { ar: 'كود اتنفّذ', en: 'code executed' } },
    { key: 'signed', label: { ar: 'توقيع', en: 'signature' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var ck = (p.payload || '').trim();
    var gadget = /system|exec|eval|__reduce__|cat \//.test(ck);
    var b64 = 'gASV' + 'QgAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJpZJSFlFKULg==';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /profile  Host: shop.example' });
    lines.push({ k: 'req', t: 'Cookie: session=' + (gadget ? b64.slice(0, 24) + '…' : 'eyJ1c2VyIjoic2FyYSIsInJvbGUiOiJjdXN0b21lciJ9') });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'app  session = pickle.loads(base64.b64decode(cookie))' });
      if (gadget) {
        lines.push({ k: 'log', t: 'pickle  GLOBAL posix system  →  REDUCE  →  os.system("' + (ck.match(/'([^']*)'/) || [,'id'])[1] + '")' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: 'uid=1001(flask) gid=1001(flask) groups=1001(flask)' });
        lines.push({ k: 'log', t: 'proc  sh -c id  → exit 0  (during unpickle, before any session check)' });
        lines.push({ k: 'note', t: { ar: 'التنفيذ حصل جوه خطوة الفك نفسها — قبل ما الكود يوصل لأي فحص للجلسة.', en: 'Execution happened inside the unpickle call itself, before the code reached any session check.' } });
        verdict = { ok: true, text: { ar: 'الكوكي نفّذ أمرًا بصلاحية خدمة الويب أثناء فك التسلسل.', en: 'The cookie ran a command as the web service account while being unpickled.' } };
        state = [
          { k: 'decoded', v: 'pickle stream, protocol 4' },
          { k: 'opcode', v: 'GLOBAL posix system → REDUCE' },
          { k: 'effect', v: 'os.system("id") at load time' },
          { k: 'runs_as', v: 'flask (uid 1001)' },
          { k: 'session_check', v: 'never reached' }
        ];
        metrics = { exec: '✔', signed: 'none', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  welcome Sara — customer account' });
        lines.push({ k: 'note', t: { ar: 'كوكي سليم: الفك رجّع كائنًا عاديًا. الخطر مش في البيانات، الخطر في قدرة الفك على تنفيذ.', en: 'A valid cookie: unpickling returned an ordinary object. The risk is not the data, it is unpickling\'s ability to execute.' } });
        verdict = { ok: false, text: { ar: 'جلسة سليمة بدون تنفيذ.', en: 'A valid session, nothing executed.' } };
        state = [{ k: 'decoded', v: '{user: sara, role: customer}' }];
        metrics = { exec: '—', signed: 'none', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'app  raw = cookie.split(".")[0]; sig = cookie.split(".")[1]' });
      lines.push({ k: 'log', t: 'app  hmac_sha256(raw, SECRET) == sig ?  — else 401' });
      if (gadget) {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  {"error":"bad_session_signature"}' });
        lines.push({ k: 'log', t: 'app.warn session rejected: signature mismatch (payload never parsed)' });
        lines.push({ k: 'note', t: { ar: 'الحمولة ما اتقرأتش أصلًا: التوقيع فشل قبل أي فك. مفيش pickle في المسار خالص.', en: 'The payload was never read: the signature failed before any parsing. There is no pickle in the path at all.' } });
        verdict = { ok: false, text: { ar: 'التوقيع فشل قبل التفسير: مفيش تنفيذ.', en: 'The signature failed before parsing: nothing executed.' } };
        state = [
          { k: 'format', v: 'base64(json) + "." + hmac_sha256' },
          { k: 'signature', v: 'invalid' },
          { k: 'parsed', v: 'no (rejected first)' },
          { k: 'deserializer', v: 'json.loads only' }
        ];
        metrics = { exec: '—', signed: 'invalid', code: '401' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  welcome Sara — customer account' });
        verdict = { ok: false, text: { ar: 'جلسة موقّعة صحيحة: نفس النتيجة للمستخدم، وبدون فك تسلسل خطير.', en: 'A correctly signed session: same result for the user, with no dangerous deserialization.' } };
        state = [{ k: 'format', v: 'base64(json) + "." + hmac_sha256' }, { k: 'signature', v: 'valid' }];
        metrics = { exec: '—', signed: 'valid', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

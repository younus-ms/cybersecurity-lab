// المحطة 10 — تجاوز المسار (path traversal): الخروج من مجلد التحميل.
// الفكرة: اسم الملف جاي من المستخدم، و«../» بترجع لفوق لحد ما توصل لملفات النظام.
// الدفاع: ما تبنِش المسار من مدخل المستخدم — خريطة معرّف إلى اسم ملف، وفحص المسار النهائي.
SEC.define({
  num: 10, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'تجاوز المسار: من ملف تقرير إلى /etc/passwd', en: 'Path traversal: from a report file to /etc/passwd' },
  subtitle: { ar: 'نقطة نقطة سلاش', en: 'dot dot slash' },
  card: {
    ar: 'رابط تحميل بياخد اسم الملف من المستخدم ويلزقه في مسار ثابت. «../../» بترجع لفوق لحد ملفات النظام، والملف بيتقرأ.',
    en: 'A download link takes the filename from the user and glues it onto a fixed path. "../../" walks upwards until it reaches system files, and the file is read out.'
  },
  fact: {
    ar: 'الكود: readFile(\'/var/app/files/\' + req.query.file). المسار النهائي لـ ../../../../etc/passwd بيبقى /etc/passwd. النسخة المشفّرة %2e%2e%2f بتعدّي فلاتر النصوص الساذجة، والنسخة المطلقة /etc/passwd بتشتغل لو الدمج بيقبل مسارًا مطلقًا.',
    en: 'The code is readFile(\'/var/app/files/\' + req.query.file). The final path for ../../../../etc/passwd resolves to /etc/passwd. The encoded form %2e%2e%2f slips past naive string filters, and an absolute path works when the concatenation accepts one.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف محتوى /etc/passwd في الرد. بعدها فعّل الدفاع: المعرّف بقى رقمًا في خريطة، والمسار النهائي بيتفحص إنه جوّه مجلد التحميل.',
    en: 'Run the payload and read /etc/passwd in the response. Then switch the defence on: the identifier becomes a key in a map, and the resolved path is checked to stay inside the download folder.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> أفضل دفاع إن المسار ما يتبنيش من مدخل المستخدم أصلًا (خريطة رقم ← ملف). ولو لازم، <b>realpath</b> + التأكد إن الناتج تحت المجلد المسموح، مش فلتر على كلمة «..» فقط.',
    en: '<b>Takeaway:</b> the best control is not building a path from user input at all (map an id to a filename). If you must, use <b>realpath</b> and confirm the result stays under the allowed directory, not a filter on the string "..".'
  },
  source: { label: 'OWASP Cheat Sheet — Input Validation (file paths)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html' },
  mitre: 'T1005',
  target: {
    name: { ar: 'متجر نور — تحميل الفواتير PDF', en: 'Noor Shop — invoice PDF download' },
    url: 'https://shop.example/download?file=report-2026-11.pdf',
    stack: { ar: 'Node 20، readFile بدمج اسم الملف', en: 'Node 20, readFile with a concatenated filename' },
    holds: { ar: 'ملفات الفواتير، ومفاتيح التطبيق في نفس الخادم', en: 'invoice files, with the app config and keys on the same host' }
  },
  control: {
    name: { ar: 'خريطة معرّف ← ملف + فحص المسار النهائي', en: 'Id-to-file map + resolved-path check' },
    layer: { ar: 'طبقة الملفات', en: 'the file layer' },
    how: {
      ar: 'الرابط بياخد رقم فاتورة، والخادم يجيب اسم الملف من جدول. ولو حصل مسار من المستخدم، بيتحوّل بـ realpath ويتأكد إنه بيبدأ بمجلد التحميل — أي خروج = 400.',
      en: 'The link carries an invoice number and the server looks the filename up in a table. Where a path must come from the user, it is resolved with realpath and must start with the download directory; anything outside is a 400.'
    }
  },
  payload: {
    label: { ar: 'قيمة file', en: 'the file value' },
    value: '../../../../etc/passwd',
    presets: [
      { label: '../../etc/passwd', value: '../../../../etc/passwd' },
      { label: { ar: 'مشفّر %2e%2e%2f', en: 'encoded %2e%2e%2f' }, value: '..%2f..%2f..%2f..%2fetc%2fpasswd' },
      { label: { ar: 'مسار مطلق', en: 'absolute path' }, value: '/etc/passwd' },
      { label: { ar: 'ملف عادي', en: 'ordinary file' }, value: 'report-2026-11.pdf' }
    ]
  },
  metrics: [
    { key: 'path', label: { ar: 'المسار النهائي', en: 'resolved path' } },
    { key: 'bytes', label: { ar: 'بايت مقروءة', en: 'bytes read' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var f = (p.payload || '').trim();
    var decoded = f.replace(/%2e/gi, '.').replace(/%2f/gi, '/');
    var escapes = /\.\.\//.test(decoded) || decoded.charAt(0) === '/';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /download?file=' + encodeURIComponent(f) + ' HTTP/1.1' });

    if (!p.defended) {
      var resolved = decoded.charAt(0) === '/' ? decoded : '/var/app/files/' + decoded;
      lines.push({ k: 'log', t: 'fs.readFile("' + resolved + '")' });
      if (escapes) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  Content-Type: application/octet-stream' });
        lines.push({ k: 'res', t: 'root:x:0:0:root:/root:/bin/bash' });
        lines.push({ k: 'res', t: 'app:x:1001:1001:app:/var/app:/usr/sbin/nologin' });
        lines.push({ k: 'log', t: 'http 200  bytes=1,842  path=' + resolved });
        lines.push({ k: 'note', t: { ar: 'مفيش أي فحص: الدمج عمل مسارًا صحيحًا للخادم، والخادم قرأ الملف اللي طُلب.', en: 'No check at all: the concatenation produced a valid path for the server, and the server read the file that was asked for.' } });
        verdict = { ok: true, text: { ar: 'الملف اللي بره مجلد التحميل اتقرأ: قائمة مستخدمي النظام ظهرت في الرد.', en: 'A file outside the download folder was read: the system user list appeared in the response.' } };
        state = [
          { k: 'input', v: f },
          { k: 'resolved', v: resolved },
          { k: 'outside_base', v: 'yes — escaped /var/app/files' },
          { k: 'bytes', v: '1,842' },
          { k: 'next_targets', v: '/var/app/.env (JWT secret, DB password)' }
        ];
        metrics = { path: resolved, bytes: '1,842', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  Content-Type: application/pdf' });
        lines.push({ k: 'res', t: '%PDF-1.7 … (November 2026 invoice)' });
        lines.push({ k: 'note', t: { ar: 'ده الملف المسموح: التحميل طبيعي. الخروج محتاج «..» أو مسارًا مطلقًا.', en: 'This is the allowed file: downloads work normally. Escaping needs \'..\' or an absolute path.' } });
        verdict = { ok: false, text: { ar: 'ملف داخل مجلد التحميل: طلب سليم.', en: 'A file inside the download folder: a legitimate request.' } };
        state = [{ k: 'resolved', v: resolved }, { k: 'inside_base', v: 'yes' }];
        metrics = { path: resolved, bytes: '48,102', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'app  invoice = db.getInvoice(Number(req.query.id))  →  filename = invoice.filename' });
      lines.push({ k: 'log', t: 'fs.realpath("/var/app/files/" + safe)  → check: result must start with /var/app/files/' });
      if (escapes) {
        lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"invalid_file"}' });
        lines.push({ k: 'log', t: 'app.warn path_traversal_attempt input="' + f + '" ip=203.0.113.44' });
        lines.push({ k: 'note', t: { ar: 'المدخل ما بقاش مسارًا: الرابط بياخد رقم فاتورة. والفحص بيرفض أي مسار نهائي خارج المجلد.', en: 'The input is no longer a path: the link carries an invoice number, and the check refuses any resolved path outside the folder.' } });
        verdict = { ok: false, text: { ar: 'الطلب اترفض 400، والمسار النهائي فضل جوّه مجلد التحميل.', en: 'The request was refused with 400 and the resolved path stayed inside the download folder.' } };
        state = [
          { k: 'route', v: 'GET /download?id=<invoice_id>' },
          { k: 'lookup', v: 'invoices.filename (from the database)' },
          { k: 'realpath', v: '/var/app/files/… (inside the folder)' },
          { k: 'response', v: '400 invalid_file' }
        ];
        metrics = { path: '/var/app/files/', bytes: '0', code: '400' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  Content-Type: application/pdf' });
        lines.push({ k: 'res', t: '%PDF-1.7 … (November 2026 invoice)' });
        verdict = { ok: false, text: { ar: 'ملف مسموح: التحميل شغّال عادي بعد التقييد.', en: 'An allowed file: downloads still work after the restriction.' } };
        state = [{ k: 'lookup', v: 'invoices#1187 → report-2026-11.pdf' }, { k: 'realpath', v: '/var/app/files/report-2026-11.pdf' }];
        metrics = { path: '/var/app/files/report-2026-11.pdf', bytes: '48,102', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

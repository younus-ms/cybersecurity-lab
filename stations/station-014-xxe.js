// المحطة 14 — XXE: كيان XML بيقرأ ملفًا من الخادم.
// الفكرة: محلّل XML بيوسّع الكيانات المعرّفة في الـ DOCTYPE، و«SYSTEM» بتقرأ ملفًا محليًا
// أو تعمل طلب شبكة. الدفاع: تعطيل الـDOCTYPE والكيانات الخارجية في المحلّل نفسه.
SEC.define({
  num: 14, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'XXE: فاتورة XML بتقرأ ملفًا من الخادم', en: 'XXE: an XML invoice reads a file off the server' },
  subtitle: { ar: 'الكيان الخارجي', en: 'the external entity' },
  card: {
    ar: 'استيراد فاتورة XML بيوسّع الكيانات. عرّف كيانًا يشاور على ملف محلي، وحطّه في حقل بيظهر في الرد — والملف بيتقرأ.',
    en: 'An XML invoice import expands entities. Define one that points at a local file and place it in a field that appears in the reply, and the file is read.'
  },
  fact: {
    ar: 'الـ<code>DOCTYPE</code> بيسمح بتعريف كيانات، و<code>SYSTEM "file:///…"</code> بيخلي المحلّل يجيب محتوى الملف ويحطه مكان الكيان. نفس الفكرة بـ<code>http://</code> بتحوّله لطلب شبكة داخلي (SSRF)، وبـ<code>php://filter</code> بتحوّله لقراءة كود مصدري.',
    en: 'A <code>DOCTYPE</code> may declare entities, and <code>SYSTEM "file:///…"</code> makes the parser fetch that file\'s content and substitute it for the entity. The same trick with <code>http://</code> turns it into an internal network request (SSRF), and with <code>php://filter</code> into reading source code.'
  },
  tryThis: {
    ar: 'شغّل الحمولة وشوف محتوى الملف جوه رد الاستيراد. بعدها فعّل الدفاع: المحلّل بيترفض أي مستند فيه DOCTYPE من الأساس، فمفيش كيانات تتوسّع.',
    en: 'Run the payload and read the file content inside the import reply. Then switch the defence on: the parser refuses any document containing a DOCTYPE, so no entity is ever expanded.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المشكلة مش في الحمولة، المشكلة في <b>صلاحية المحلّل</b>. عطّل الـDOCTYPE والكيانات الخارجية، ولو ينفع استبدل XML بـJSON — النوع ده من الملفات مش محتاج كيانات.',
    en: '<b>Takeaway:</b> the payload is not the problem; the <b>parser\'s permissions</b> are. Disable DOCTYPE and external entities, and where possible replace XML with JSON, which has no entities at all.'
  },
  source: { label: 'OWASP Cheat Sheet — XML External Entity Prevention', url: 'https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html' },
  mitre: 'T1005',
  target: {
    name: { ar: 'متجر نور — استيراد فاتورة XML', en: 'Noor Shop — XML invoice import' },
    url: 'https://shop.example/api/import',
    stack: { ar: 'PHP 8.3 + libxml، المحلّل بيفتح الكيانات افتراضيًا', en: 'PHP 8.3 + libxml, entities enabled by default' },
    holds: { ar: 'ملفات التطبيق وبيانات الاتصال على نفس الخادم', en: 'app files and connection strings on the same host' }
  },
  control: {
    name: { ar: 'تعطيل DOCTYPE والكيانات الخارجية', en: 'Disable DOCTYPE and external entities' },
    layer: { ar: 'إعداد المحلّل', en: 'parser configuration' },
    how: {
      ar: 'في PHP: <code>LIBXML_NONET</code> مع رفض المستندات اللي فيها DOCTYPE. في بايثون: <code>defusedxml</code>. في جافا: <code>disallow-doctype-decl=true</code>. القاعدة: المحلّل ما يقدرش يفتح ملفًا ولا اتصالًا.',
      en: 'In PHP: <code>LIBXML_NONET</code> plus rejecting documents that carry a DOCTYPE. In Python: <code>defusedxml</code>. In Java: <code>disallow-doctype-decl=true</code>. The rule: the parser cannot open a file or a connection.'
    }
  },
  payload: {
    label: { ar: 'مستند XML', en: 'the XML document' },
    value: '<?xml version="1.0"?><!DOCTYPE invoice [<!ENTITY x SYSTEM "file:///etc/passwd">]><invoice><note>&x;</note></invoice>',
    presets: [
      { label: { ar: 'قراءة ملف', en: 'read a file' }, value: '<?xml version="1.0"?><!DOCTYPE invoice [<!ENTITY x SYSTEM "file:///etc/passwd">]><invoice><note>&x;</note></invoice>' },
      { label: { ar: 'طلب شبكة داخلية', en: 'internal request' }, value: '<?xml version="1.0"?><!DOCTYPE invoice [<!ENTITY x SYSTEM "http://169.254.169.254/latest/meta-data/">]><invoice><note>&x;</note></invoice>' },
      { label: { ar: 'فاتورة سليمة', en: 'a valid invoice' }, value: '<?xml version="1.0"?><invoice><note>INV-2026-1187</note><total>4200</total></invoice>' }
    ]
  },
  metrics: [
    { key: 'entity', label: { ar: 'كيانات اتوسّعت', en: 'entities expanded' } },
    { key: 'bytes', label: { ar: 'بايت في الرد', en: 'bytes in reply' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var xml = (p.payload || '').trim();
    var dtd = /<!DOCTYPE/i.test(xml) && /<!ENTITY/i.test(xml);
    var external = /SYSTEM\s+"(file|http|php|expect)/i.test(xml);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /api/import  Content-Type: application/xml' });
    lines.push({ k: 'req', t: xml.slice(0, 120) });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'xml.parse(body, resolve_entities=true, load_external_dtd=true)' });
      if (dtd && external) {
        var isFile = /file:\/\//i.test(xml);
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"imported":1,"note":"…"}' });
        if (isFile) {
          lines.push({ k: 'res', t: 'note: root:x:0:0:root:/root:/bin/bash  flask:x:1001:1001::/var/app:/usr/sbin/nologin' });
          lines.push({ k: 'log', t: 'libxml  entity x → file:///etc/passwd  (1,842 bytes read)' });
          state = [
            { k: 'doctype', v: 'present' },
            { k: 'entity', v: 'x = SYSTEM file:///etc/passwd' },
            { k: 'expanded_into', v: '/invoice/note (echoed in the reply)' },
            { k: 'read', v: '/etc/passwd (1,842 bytes)' }
          ];
          metrics = { entity: '1', bytes: '1,842', code: '200' };
        } else {
          lines.push({ k: 'res', t: 'note: ami-id  i-0a13c9f2  instance-type  t3.small' });
          lines.push({ k: 'log', t: 'libxml  entity x → http://169.254.169.254/latest/meta-data/  (200)' });
          state = [
            { k: 'doctype', v: 'present' },
            { k: 'entity', v: 'x = SYSTEM http://169.254.169.254/…' },
            { k: 'effect', v: 'server-side request from the parser' }
          ];
          metrics = { entity: '1', bytes: '212', code: '200' };
        }
        lines.push({ k: 'note', t: { ar: 'المحلّل نفسه هو اللي فتح الملف/الطلب — مش التطبيق. صلاحية المحلّل هي الحد الحقيقي.', en: 'The parser itself opened the file or made the request, not the application. The parser\'s privileges are the real boundary.' } });
        verdict = { ok: true, text: { ar: 'الكيان الخارجي اتوسّع ومحتواه ظهر في الرد.', en: 'The external entity expanded and its content appeared in the reply.' } };
      } else if (dtd) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  imported 1 invoice' });
        lines.push({ k: 'note', t: { ar: 'DOCTYPE موجود لكن مفيش كيان SYSTEM — جرّب الحمولة اللي فيها ملف.', en: 'A DOCTYPE is present but no SYSTEM entity: try the payload that points at a file.' } });
        verdict = { ok: false, text: { ar: 'مفيش كيان خارجي: ما اتقرأش شيء.', en: 'No external entity: nothing was read.' } };
        state = [{ k: 'doctype', v: 'present' }, { k: 'entity', v: 'none' }];
        metrics = { entity: '0', bytes: '0', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  imported 1 invoice (INV-2026-1187)' });
        lines.push({ k: 'note', t: { ar: 'فاتورة سليمة: مفيش DOCTYPE ولا كيانات.', en: 'A valid invoice: no DOCTYPE, no entities.' } });
        verdict = { ok: false, text: { ar: 'مستند سليم بدون كيانات.', en: 'A valid document with no entities.' } };
        state = [{ k: 'doctype', v: 'absent' }];
        metrics = { entity: '0', bytes: '0', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'xml.parse(body, resolve_entities=false, load_external_dtd=false, LIBXML_NONET)' });
      if (dtd) {
        lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"doctype_not_allowed"}' });
        lines.push({ k: 'log', t: 'import.warn rejected: DOCTYPE present (no entities expanded)' });
        lines.push({ k: 'note', t: { ar: 'الرفض حصل قبل التوسيع: مفيش ملف اتقرأ ومفيش طلب خرج.', en: 'The refusal happened before expansion: no file was read and no request left.' } });
        verdict = { ok: false, text: { ar: 'أي مستند فيه DOCTYPE بيترفض: المحلّل ما بيوسّعش كيانات.', en: 'Any document with a DOCTYPE is refused: the parser expands no entities.' } };
        state = [
          { k: 'resolve_entities', v: 'false' },
          { k: 'load_external_dtd', v: 'false' },
          { k: 'network', v: 'disabled (LIBXML_NONET)' },
          { k: 'response', v: '400 doctype_not_allowed' }
        ];
        metrics = { entity: '0', bytes: '0', code: '400' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  imported 1 invoice (INV-2026-1187)' });
        verdict = { ok: false, text: { ar: 'فاتورة سليمة: الاستيراد شغّال عادي بعد التعطيل.', en: 'A valid invoice: imports still work after the change.' } };
        state = [{ k: 'resolve_entities', v: 'false' }, { k: 'imported', v: '1' }];
        metrics = { entity: '0', bytes: '0', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

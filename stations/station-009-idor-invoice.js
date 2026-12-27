// المحطة 9 — IDOR: تغيير رقم الفاتورة يفتح فواتير غيرك.
// الفكرة: الصلاحية بتتفحص على «أنت مسجّل دخول؟» مش على «الفاتورة دي بتاعتك؟».
// الدفاع: تفويض على مستوى الكائن (object-level authorization) على كل قراءة.
SEC.define({
  num: 9, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'IDOR: رقم الفاتورة بس، والبيانات بتاعت غيرك', en: 'IDOR: change one number and read someone else\'s invoice' },
  subtitle: { ar: 'مسجّل دخول ≠ مسموح له', en: 'logged in is not the same as allowed' },
  card: {
    ar: 'الواجهة بتجيب /api/invoice/1002 بمعرّف تسلسلي بدون ما تسأل: الفاتورة دي بتاعة مين؟ فتغيّر الرقم وتقرأ فواتير عملاء تانيين.',
    en: 'The API serves /api/invoice/1002 by sequential id without asking who owns it, so you change the number and read other customers\' invoices.'
  },
  fact: {
    ar: 'الفحص الموجود: توكن صحيح؟ نعم. الفحص الناقص: invoice.customer_id == session.user_id؟ لا يُفحص. المعرّف تسلسلي (1001, 1002, …) فالتعداد بسيط: 1,000 طلب يغطي كل العملاء. النتيجة بيانات مالية وقانونية لكيان تالت.',
    en: 'The existing check asks "is the token valid?", and it is. The missing check asks "does invoice.customer_id equal session.user_id?", and nobody asks it. Ids are sequential, so enumeration is trivial: a thousand requests cover every customer, and the result is financial and legal data belonging to third parties.'
  },
  tryThis: {
    ar: 'غيّر الرقم لـ 1003 وشوف فاتورة عميل تاني بالاسم والرقم الضريبي. بعدها فعّل الدفاع: نفس الطلب بيرجع 404 — مش 403 — عشان ما يتأكدش للمهاجم إن الفاتورة موجودة.',
    en: 'Change the number to 1003 and read another customer\'s invoice with their name and tax number. Then switch the defence on: the same request returns 404 rather than 403, so the attacker cannot even confirm the invoice exists.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المصادقة بتقول «مين أنت»، والتفويض بيقول «إيه المسموح لك». كل قراءة لكائن لازم تسأل السؤال التاني — و<b>404</b> أنضف من <b>403</b> لأنه ما بيسرّبش وجود البيانات.',
    en: '<b>Takeaway:</b> authentication answers "who are you", authorization answers "what may you touch". Every object read needs the second question, and a <b>404</b> is cleaner than a <b>403</b> because it leaks nothing about existence.'
  },
  source: { label: 'OWASP Top 10:2025 — A01 Broken Access Control', url: 'https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/' },
  mitre: 'T1190',
  target: {
    name: { ar: 'متجر نور — واجهة الفواتير', en: 'Noor Shop — invoices API' },
    url: 'https://api.shop.example/api/invoice/1002',
    stack: { ar: 'REST بمعرّفات تسلسلية، تحقق من التوكن فقط', en: 'REST with sequential ids, token check only' },
    holds: { ar: 'فواتير كل العملاء: أسماء، أرقام ضريبية، مبالغ', en: 'every customer invoice: names, tax ids, amounts' }
  },
  control: {
    name: { ar: 'تفويض على مستوى الكائن', en: 'Object-level authorization' },
    layer: { ar: 'طبقة الوصول للبيانات', en: 'the data access layer' },
    how: {
      ar: 'كل استعلام بيضيف شرط الملكية: WHERE id = ? AND customer_id = ?. لو الصف مش ملك الجلسة، الرد 404 زي ما لو مش موجود. ومعرّفات عشوائية (UUID) تقلّل التعداد كطبقة إضافية.',
      en: 'Every query carries the ownership condition: WHERE id = ? AND customer_id = ?. If the row is not the session\'s, the answer is 404 as though it did not exist. Random ids (UUIDs) make enumeration harder as an extra layer.'
    }
  },
  payload: {
    label: { ar: 'رقم الفاتورة', en: 'invoice number' },
    value: '1003',
    presets: [
      { label: { ar: '1003 (عميل تاني)', en: '1003 (another customer)' }, value: '1003' },
      { label: '1042', value: '1042' },
      { label: '1002 (فاتورتي)', value: '1002' }
    ]
  },
  metrics: [
    { key: 'owner', label: { ar: 'صاحب الفاتورة', en: 'invoice owner' } },
    { key: 'leak', label: { ar: 'حقول مسرّبة', en: 'fields exposed' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var id = parseInt((p.payload || '').replace(/[^0-9]/g, ''), 10);
    if (isNaN(id)) id = 1003;
    var mine = id === 1002;
    var lines = [], verdict, state = [], metrics;
    var owners = [
      { ar: 'شركة النيل للتوريدات', en: 'Nile Supplies Co.' },
      { ar: 'شركة الدلتا للتقنية', en: 'Delta Tech' },
      { ar: 'أوريكس للشحن', en: 'Oryx Freight' },
      { ar: 'سمارت لاب', en: 'SmartLab' }
    ];
    var ownerTxt = SEC.pick(owners[((id - 1002) % 4 + 4) % 4]);
    var owner = 'customer #' + (id - 1001) + ' — ' + ownerTxt;

    lines.push({ k: 'req', t: 'GET /api/invoice/' + id + ' HTTP/1.1  Authorization: Bearer <valid token for customer 1002>' });

    if (!p.defended) {
      if (mine) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  your own invoice: 4,200 EGP' });
        lines.push({ k: 'note', t: { ar: 'دي فاتورتك إنت: سلوك طبيعي. الهجوم بيبدأ لما الرقم يتغيّر.', en: 'This is your own invoice: normal behaviour. The attack starts when the number changes.' } });
        verdict = { ok: false, text: { ar: 'فاتورتك أنت: الطلب سليم.', en: 'Your own invoice: a legitimate request.' } };
        state = [{ k: 'invoice', v: '1002' }, { k: 'customer_id', v: '1002 (الجلسة)' }, { k: 'total', v: '4,200 EGP' }];
        metrics = { owner: 'you', leak: '0', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: '{"invoice":' + id + ',"customer":"' + ownerTxt + '","tax_id":"5' + id + '8-9","total":18750,"items":7}' });
        lines.push({ k: 'log', t: 'api.invoice GET id=' + id + ' session_customer=1002 owner_customer=' + (id - 1001) + ' access=ALLOWED' });
        lines.push({ k: 'note', t: { ar: 'الصف اتقرأ من غير أي شرط ملكية: التوكن صح، لكن مفيش سؤال عن صاحب الفاتورة.', en: 'The row was read with no ownership condition: the token is valid, but nobody asked who owns the invoice.' } });
        lines.push({ k: 'note', t: { ar: 'التوكن صح، بس الفاتورة مش بتاعت الجلسة. الخادم ما سألش السؤال التاني.', en: 'The token is valid, but the invoice does not belong to the session. The server never asked the second question.' } });
        verdict = { ok: true, text: { ar: 'فاتورة عميل تاني ظهرت كاملة: ' + owner + '، رقم ضريبي، 18,750 جنيه.', en: 'Another customer\'s invoice came back in full: ' + owner + ', tax id, 18,750 EGP.' } };
        state = [
          { k: 'request_id', v: String(id) },
          { k: 'session_customer', v: '1002' },
          { k: 'row_customer', v: String(id - 1001) },
          { k: 'fields', v: 'name, tax_id, total, items, address' },
          { k: 'enumeration', v: '1001…1100 → 100 invoices in ~40 s' }
        ];
        metrics = { owner: '#' + (id - 1001), leak: '5', code: '200' };
      }
    } else {
      if (mine) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  your own invoice: 4,200 EGP' });
        verdict = { ok: false, text: { ar: 'فاتورتك أنت: مسموح.', en: 'Your own invoice: allowed.' } };
        state = [{ k: 'query', v: 'SELECT … WHERE id=1002 AND customer_id=1002' }, { k: 'rows', v: '1' }];
        metrics = { owner: 'you', leak: '0', code: '200' };
      } else {
        lines.push({ k: 'log', t: 'sql  SELECT … FROM invoices WHERE id = ' + id + ' AND customer_id = 1002' });
        lines.push({ k: 'res', t: 'HTTP/1.1 404 Not Found  ·  {"error":"not_found"}' });
        lines.push({ k: 'log', t: 'api.invoice id=' + id + ' session_customer=1002 rows=0 result=404' });
        lines.push({ k: 'note', t: { ar: 'الشرط بقى في الاستعلام نفسه، والرد 404 مش 403 — فالمهاجم ما بيعرفش حتى لو الفاتورة موجودة.', en: 'The condition is inside the query, and the answer is 404 rather than 403, so the attacker cannot even confirm existence.' } });
        verdict = { ok: false, text: { ar: 'الفاتورة مش ظاهرة: شرط الملكية جوّه الاستعلام، والرد 404.', en: 'The invoice is not visible: ownership is in the query, and the answer is 404.' } };
        state = [
          { k: 'query', v: 'SELECT … FROM invoices WHERE id = ' + id + ' AND customer_id = 1002' },
          { k: 'rows', v: '0' },
          { k: 'response', v: '404 not_found (no hint that the invoice exists)' }
        ];
        metrics = { owner: 'hidden', leak: '0', code: '404' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 20 — معالجة الاستثناءات: رد «تم» على طلب فشل.
// الفكرة: try/catch واسع بيبلع كل خطأ ويرجّع نجاحًا. النتيجة: العميل فاكر إنه اشترى،
// والمخزون نقص، والفلوس ما اتحصلتش — حالة غير متّسقة.
// الدفاع: فشل مُغلق (fail closed)، معاملة واحدة (transaction)، أنواع أخطاء صريحة، ومفتاح idempotency.
SEC.define({
  num: 20, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'خطأ مبتلع: رد «تم» لطلب فشل', en: 'A swallowed error: "done" for a failed order' },
  subtitle: { ar: 'المخزون نقص والفلوس ما اتحصلتش', en: 'stock dropped, money never taken' },
  card: {
    ar: 'الدفع بيفشل، والكود بيمسك كل خطأ ويرجّع «تم». الطلب اتحفظ، المخزون نقص، والعميل استلم رسالة نجاح على عملية مش موجودة.',
    en: 'The payment fails, the code catches every error and returns "done". The order is stored, stock drops, and the customer gets a success message for something that never happened.'
  },
  fact: {
    ar: 'معالجة الاستثناءات جزء من التصميم، مش تفصيلة. <code>catch (e) { return {status:"ok"} }</code> بيحوّل كل فشل لنجاح ظاهري. النتيجة: عميل بيعتقد إنه دفع، مخزون محجوز بدون مقابل، وتقارير مالية ما بتطابقش الواقع. الإصدار 2025 من OWASP Top 10 ضاف الفئة دي كـA10.',
    en: 'Exception handling is design, not detail. <code>catch (e) { return {status:"ok"} }</code> turns every failure into apparent success: a customer who believes they paid, stock reserved with no revenue, and financial reports that do not match reality. The 2025 OWASP Top 10 added this class as A10.'
  },
  tryThis: {
    ar: 'جرّب «مهلة بوابة الدفع» وشوف الرد والحالة. بعدين فعّل الدفاع: الرد 502 بمعرّف إعادة محاولة، والمعاملة اترجعت، والمخزون رجع زي ما كان.',
    en: 'Run the gateway-timeout case and read the reply and the state. Then switch the defence on: a 502 with a retry id, the transaction rolled back, and stock back where it started.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الفشل لازم يبان. <b>معاملة واحدة</b> للخطوات المالية، <b>أنواع أخطاء صريحة</b> بدل catch شامل، و<b>fail closed</b>: لو ما اتحققتش، ما تعتبرهاش نجحت.',
    en: '<b>Takeaway:</b> failure must be visible. One <b>transaction</b> across the money steps, <b>explicit error types</b> instead of a blanket catch, and <b>fail closed</b>: if you could not verify it, do not call it a success.'
  },
  source: { label: 'OWASP Top 10:2025 — A10 Mishandling of Exceptional Conditions', url: 'https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/' },
  mitre: 'CWE-703',
  target: {
    name: { ar: 'متجر نور — إتمام الطلب', en: 'Noor Shop — checkout' },
    url: 'https://shop.example/api/checkout',
    stack: { ar: 'Node 20، try/catch واسع، خصم المخزون قبل الدفع', en: 'Node 20, a broad try/catch, stock decremented before payment' },
    holds: { ar: 'المخزون وحالة الطلب وسجل المدفوعات', en: 'stock, order state and the payment ledger' }
  },
  control: {
    name: { ar: 'معاملة واحدة + فشل مُغلق + مفتاح idempotency', en: 'One transaction + fail closed + idempotency key' },
    layer: { ar: 'طبقة العمل', en: 'the business layer' },
    how: {
      ar: 'الخصم والدفع وحفظ الطلب في معاملة واحدة (commit أو rollback). أي خطأ معروف بيرجع كوده (402/502/409)، وغير المتوقع 500 بمعرّف. ومفتاح idempotency بيمنع تكرار الخصم لو العميل أعاد المحاولة.',
      en: 'Reserve, charge and persist inside one transaction (commit or rollback). Known failures return their own codes (402/502/409) and anything unexpected returns 500 with an id. An idempotency key stops a retry from charging twice.'
    }
  },
  choice: {
    label: { ar: 'حالة بوابة الدفع', en: 'payment gateway outcome' },
    options: [
      { label: { ar: 'مهلة (timeout)', en: 'timeout' }, value: 'timeout' },
      { label: { ar: 'رفض البطاقة', en: 'card declined' }, value: 'declined' },
      { label: { ar: 'نجاح', en: 'success' }, value: 'ok' }
    ]
  },
  metrics: [
    { key: 'state', label: { ar: 'حالة الطلب', en: 'order state' } },
    { key: 'stock', label: { ar: 'المخزون', en: 'stock' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var mode = p.choice || 'timeout';
    var lines = [], verdict, state = [], metrics;
    var stock0 = 18;

    lines.push({ k: 'req', t: 'POST /api/checkout  {"sku":"CUP-7","qty":1,"amount":240}' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'order  reserve stock: 18 → 17  (committed immediately)' });
      lines.push({ k: 'log', t: 'pay    gateway.charge(240) → ' + (mode === 'ok' ? 'approved' : mode === 'declined' ? 'declined (insufficient funds)' : 'ETIMEDOUT after 30 s') });
      lines.push({ k: 'log', t: 'catch  (e) { logger.warn(e); return { status: "ok" } }   ← every error lands here' });
      lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"status":"ok","order":"ORD-88231"}' });
      if (mode !== 'ok') {
        lines.push({ k: 'note', t: { ar: 'العميل شاف «تم». المخزون نقص فعليًا، والدفع ما تمش، والطلب محفوظ كأنه ناجح. أي تقرير مبيعات هيبقى غلط.', en: 'The customer saw "done". Stock really dropped, the payment never happened, and the order is stored as successful. Every sales report is now wrong.' } });
        verdict = { ok: true, text: { ar: 'فشل الدفع اتخبّى: رد نجاح، مخزون ناقص، وطلب بلا مقابل.', en: 'The payment failure was hidden: a success reply, missing stock, and an order with no money behind it.' } };
        state = [
          { k: 'gateway', v: mode === 'declined' ? 'declined' : 'timeout' },
          { k: 'response', v: '200 {"status":"ok"}' },
          { k: 'order', v: 'ORD-88231 (status=paid, wrongly)' },
          { k: 'stock', v: '18 → 17' },
          { k: 'ledger', v: 'no charge recorded' }
        ];
        metrics = { state: 'paid', stock: '17', code: '200' };
      } else {
        lines.push({ k: 'note', t: { ar: 'في حالة النجاح الحقيقي، الرد صح. المشكلة إن نفس الرد بيطلع في حالة الفشل كمان — مفيش فرق بينهم.', en: 'On a real success this reply is correct. The problem is that the same reply also comes out on failure: the two are indistinguishable.' } });
        verdict = { ok: false, text: { ar: 'دفع ناجح فعلًا: الرد سليم هنا، والخطر في الحالات التانية.', en: 'A genuinely successful charge: this reply is fine, and the danger is in the other cases.' } };
        state = [{ k: 'gateway', v: 'approved' }, { k: 'stock', v: '18 → 17' }, { k: 'ledger', v: '+240 EGP' }];
        metrics = { state: 'paid', stock: '17', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'tx     BEGIN  ·  reserve stock (row lock on sku CUP-7)' });
      lines.push({ k: 'log', t: 'pay    gateway.charge(240, idempotency_key=ord-88231-1)' });
      if (mode === 'ok') {
        lines.push({ k: 'log', t: 'tx     COMMIT  (stock 18 → 17, ledger +240)' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"status":"paid","order":"ORD-88231"}' });
        verdict = { ok: false, text: { ar: 'نجاح حقيقي: الرد 200 والحالة متّسقة.', en: 'A real success: 200 and consistent state.' } };
        state = [{ k: 'tx', v: 'committed' }, { k: 'stock', v: '18 → 17' }, { k: 'ledger', v: '+240 EGP' }];
        metrics = { state: 'paid', stock: '17', code: '200' };
      } else {
        lines.push({ k: 'log', t: 'tx     ROLLBACK  (stock back to 18, no ledger row)' });
        lines.push({ k: 'res', t: mode === 'declined'
          ? 'HTTP/1.1 402 Payment Required  ·  {"status":"declined","retry":"none","ref":"pay-9d21"}'
          : 'HTTP/1.1 502 Bad Gateway  ·  {"status":"unknown","retry":"safe","ref":"pay-9d21"}' });
        lines.push({ k: 'log', t: 'alert  gateway ' + (mode === 'declined' ? 'declines' : 'timeouts') + ' > 1% → paged on-call  ref=pay-9d21' });
        lines.push({ k: 'note', t: { ar: 'الفشل ظهر للعميل بكوده، والمعاملة اترجعت، والمخزون رجع. المفتاح نفسه بيمنع خصمين لو العميل أعاد المحاولة.', en: 'The failure reached the customer with its own code, the transaction rolled back and stock returned. The same key prevents a double charge if the customer retries.' } });
        verdict = { ok: false, text: { ar: 'الفشل ظهر بوضوح: حالة متّسقة، ولا شيء اتحسب مرتين.', en: 'The failure is visible: consistent state, and nothing counted twice.' } };
        state = [
          { k: 'gateway', v: mode },
          { k: 'tx', v: 'rolled back' },
          { k: 'stock', v: '18 (unchanged)' },
          { k: 'response', v: mode === 'declined' ? '402 declined' : '502 unknown, retry safe' },
          { k: 'idempotency', v: 'ord-88231-1 (replay returns the same result)' }
        ];
        metrics = { state: mode === 'declined' ? 'declined' : 'unknown', stock: '18', code: mode === 'declined' ? '402' : '502' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

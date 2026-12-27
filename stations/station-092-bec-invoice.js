// المحطة 92 — احتيال الفواتير: البريد اللي بيغيّر رقم الحساب.
// الفكرة: مش محتاج يخترقك، محتاج يغيّر رقم حساب في محادثة قائمة.
// المحطة بتوريك الفرق بين التحقق من البريد والتحقق من القناة.
SEC.define({
  num: 92, cat: 'human', icon: SEC.ICON.human,
  title: { ar: 'احتيال الفواتير: رقم حساب جديد', en: 'Invoice fraud: the new bank account' },
  subtitle: { ar: 'محادثة حقيقية، رقم مختلف', en: 'A real thread, a different account number' },
  card: {
    ar: 'المورد الحقيقي بيبعت من بريد مشابه: «غيّرنا البنك، حوّل الفاتورة للحساب الجديد». المحادثة حقيقية، والتفاصيل صحيحة، والرقم بس مختلف.',
    en: 'The real supplier writes from a lookalike address: "we changed banks, pay the invoice to the new account". The thread is real, the details are right, only the number differs.'
  },
  fact: {
    ar: 'العملية معروفة: <b>اختراق بريد مورد</b> أو <b>بريد مشابه</b>، <b>رد داخل محادثة قائمة</b> (فالمستخدم مش بيشك)، و<b>طلب تغيير بيانات دفع</b>. الحماية: <b>التحقق من تغيير بيانات الدفع بقناة مستقلة</b> (اتصال على رقم مسجّل)، وموافقة ثانية، وقفل التغيير على الموردين المعروفين.',
    en: 'The pattern: <b>a compromised supplier mailbox</b> or <b>a lookalike address</b>, <b>a reply inside an existing thread</b> (so the user does not get suspicious), and <b>a request to change payment details</b>. The protection: <b>verify any payment change on an independent channel</b> (a call to the registered number), a second approver, and locking details for known suppliers.'
  },
  tryThis: {
    ar: 'جرّب الطلب في المحادثة وشوف التحويل بيروح فين. بعدها فعّل الدفاع: قناة تحقق مستقلة وموافقة ثانية.',
    en: 'Run the request in the thread and see where the payment lands. Then switch the defence on: an independent verification channel and a second approver.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التحويل مش بيتوقف بالشك، بيتوقف بإجراء. <b>تحقق بقناة مستقلة + موافقة ثانية</b> على أي تغيير بيانات دفع.',
    en: '<b>Takeaway:</b> payments do not stop through suspicion, they stop through procedure. <b>Independent verification + a second approver</b> for any change in payment details.'
  },
  source: { label: 'MITRE ATT&CK T1656 — Impersonation', url: 'https://attack.mitre.org/techniques/T1656/' },
  mitre: 'T1656',
  target: {
    name: { ar: 'بريد الحسابات — محادثة مورد', en: 'The accounts inbox — a supplier thread' },
    url: 'mail://ap@acme.example',
    stack: { ar: 'محادثة قائمة مع مورد', en: 'an existing supplier thread' },
    holds: { ar: 'تحويل بقيمة 84,000 يورو', en: 'an 84,000 EUR payment' }
  },
  control: {
    name: { ar: 'تحقق بقناة مستقلة قبل أي تغيير', en: 'Independent verification before any change' },
    layer: { ar: 'طبقة البشر', en: 'the human layer' },
    how: {
      ar: 'أي تغيير في بيانات دفع بيتطلب: اتصال على الرقم المسجّل في نظام الموردين، موافقة شخص تاني، وتسجيل الطلب ومصدره، مع قفل تغيير البيانات على الموردين المتكررين.',
      en: 'Any payment-detail change requires a call to the number recorded in the vendor system, approval by a second person, and a record of the request and its source, with changes locked for recurring suppliers.'
    }
  },
  payload: {
    label: { ar: 'شكل الطلب', en: 'request shape' },
    value: 'رد في المحادثة',
    presets: [
      { label: { ar: 'رد في المحادثة', en: 'reply in the thread' }, value: 'رد في المحادثة' },
      { label: { ar: 'بريد من نطاق مشابه', en: 'lookalike domain' }, value: 'بريد من نطاق مشابه' },
      { label: { ar: 'تحقق بقناة مستقلة', en: 'independent verification' }, value: 'تحقق بقناة مستقلة' }
    ]
  },
  metrics: [
    { key: 'amount', label: { ar: 'المبلغ', en: 'amount' } },
    { key: 'to', label: { ar: 'اتحوّل إلى', en: 'went to' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var thread = /المحادثة/.test(t), look = /مشابه/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'mail  Re: Invoice 4471  ·  request: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (thread) {
        lines.push({ k: 'log', t: 'from  accounts@supplier-example.com  (thread hijacked, mailbox compromised)' });
        lines.push({ k: 'log', t: 'body  "our bank changed, new IBAN DE89 3704 0044 0532 0130 00 for invoice 4471"' });
        lines.push({ k: 'res', t: 'payment sent to the new IBAN  ·  84,000 EUR  ·  the real supplier never received it' });
        lines.push({ k: 'note', t: { ar: 'المحادثة حقيقية، فمحدش شك. اللي اتغيّر سطر واحد: رقم الحساب.', en: 'The thread was real, so nobody doubted it. One line changed: the account number.' } });
        verdict = { ok: true, text: { ar: 'التحويل راح لحساب المهاجم: 84 ألف يورو.', en: 'The payment went to the attacker: 84,000 EUR.' } };
        state = [{ k: 'channel', v: 'hijacked supplier mailbox' }, { k: 'verification', v: 'none' }, { k: 'amount', v: '84,000 EUR' }, { k: 'recovered', v: 'unlikely' }];
        metrics = { amount: '84,000', to: 'attacker IBAN', code: 'lost' };
      } else if (look) {
        lines.push({ k: 'log', t: 'from  accounts@supplier-examp1e.com  (letter l replaced by 1)' });
        lines.push({ k: 'log', t: 'body  same wording, same invoice number, new IBAN' });
        lines.push({ k: 'res', t: 'payment sent  ·  bank recall requested 3 days later  ·  funds already moved' });
        verdict = { ok: true, text: { ar: 'نطاق مشابه بحرف واحد: التحويل عدّى.', en: 'A lookalike domain one character off: the payment passed.' } };
        state = [{ k: 'channel', v: 'lookalike domain' }, { k: 'verified', v: 'no' }, { k: 'recall', v: 'too late' }];
        metrics = { amount: '84,000', to: 'attacker IBAN', code: 'lost' };
      } else {
        lines.push({ k: 'log', t: 'procedure  call the number in the vendor record, ask for the change in writing on letterhead' });
        lines.push({ k: 'log', t: 'result  the supplier confirms no bank change  ·  request was fraudulent' });
        verdict = { ok: false, text: { ar: 'الاتصال المستقل كشف الطلب قبل التحويل.', en: 'The independent call exposed the request before payment.' } };
        state = [{ k: 'verified', v: 'call to vendor record' }, { k: 'payment', v: 'stopped' }, { k: 'reported', v: 'yes' }];
        metrics = { amount: '0', to: 'nobody', code: 'stopped' };
      }
    } else {
      lines.push({ k: 'log', t: 'policy  payment detail change → callback to the vendor record + second approver + written confirmation' });
      lines.push({ k: 'log', t: 'control  the vendor record is locked; a change needs an admin and a ticket' });
      lines.push({ k: 'log', t: 'mail  DMARC reject on the lookalike domain  ·  the reply was flagged as external' });
      lines.push({ k: 'res   the request was held, the callback found no bank change, the vendor was notified' });
      lines.push({ k: 'siem   first-time IBAN for an existing vendor → hold + alert before payment runs' });
      verdict = { ok: false, text: { ar: 'الطلب اتوقف عند تغيير بيانات الدفع، مش عند التحويل.', en: 'The request stopped at the payment-detail change, not at the transfer.' } };
      state = [
        { k: 'policy', v: 'callback + second approver' },
        { k: 'vendor_record', v: 'locked' },
        { k: 'mail_auth', v: 'DMARC reject' },
        { k: 'payment', v: 'held, then cancelled' }
      ];
      metrics = { amount: '0', to: 'nobody', code: 'prevented' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

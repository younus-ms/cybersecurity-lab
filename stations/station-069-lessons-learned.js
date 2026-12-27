// المحطة 69 — الدرس المستفاد: من الحادث إلى تغيير دائم.
// الفكرة: الحادث اللي بيتقفل بلا تغيير هيتكرر. المحطة بتوريك الفرق بين
// «تقرير اتكتب» و«ضابط اتغيّر» — والفرق بينهما هو مقياس نضج الفريق.
SEC.define({
  num: 69, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'الدرس المستفاد: من الحادث لتغيير دائم', en: 'Lessons learned: from incident to permanent change' },
  subtitle: { ar: 'تقرير اتكتب ولا ضابط اتغيّر؟', en: 'A report written, or a control changed?' },
  card: {
    ar: 'اجتماع الدرس المستفاد بيرجّع أربع أسئلة: إيه اللي خلّى الهجوم ينجح؟ إيه اللي خلّى الكشف يتأخر؟ إيه اللي اشتغل صح؟ وإيه التغيير اللي هيمنع التكرار — ومين مسؤوله وإمتى؟',
    en: 'The review answers four questions: what let the attack succeed, what delayed detection, what worked, and what change prevents a repeat, owned by whom and by when.'
  },
  fact: {
    ar: 'الدرس المستفاد مش لوم. هو <b>تغيير قابل للقياس</b>: قاعدة كشف جديدة، صلاحية اتشالت، نسخة احتياطية اتعملها اختبار استعادة، أو خطوة اتضافت للخطة. ولو مفيش بند له مالك وتاريخ، هو مش درس، هو ملاحظة.',
    en: 'A lesson is not blame. It is a <b>measurable change</b>: a new detection rule, a permission removed, a restore test performed, or a step added to the plan. Without an owner and a date, it is a note, not a lesson.'
  },
  tryThis: {
    ar: 'جرّب اجتماعًا بلا تغييرات وشوف الحادث بيتكرر. بعدها فعّل الدفاع: كل درس بقى بندًا بمالك وتاريخ واختبار.',
    en: 'Run a review with no changes and watch the incident return. Then switch the defence on: every lesson becomes an item with an owner, a date and a test.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الدرس بيتقاس بالتغيير، مش بالتقرير. <b>بند + مالك + تاريخ + اختبار</b> هو اللي بيمنع التكرار.',
    en: '<b>Takeaway:</b> a lesson is measured by the change, not the report. <b>An item, an owner, a date and a test</b> is what prevents a repeat.'
  },
  source: { label: 'NIST SP 800-61 Rev. 2 — Post-incident activity', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final' },
  mitre: 'T1486',
  target: {
    name: { ar: 'اجتماع الدرس المستفاد', en: 'The post-incident review' },
    url: 'ir://review/INC-2291',
    stack: { ar: 'فريق من 6، حادث واحد', en: 'a team of six, one incident' },
    holds: { ar: 'ما إذا كان الحادث هيتكرر', en: 'whether the incident repeats' }
  },
  control: {
    name: { ar: 'بند تغيير بمالك وتاريخ واختبار', en: 'A change item with an owner, a date and a test' },
    layer: { ar: 'طبقة العمليات', en: 'the operations layer' },
    how: {
      ar: 'كل درس بيتحوّل لمهمة في نظام التذاكر: وصف التغيير، مالك، تاريخ استحقاق، واختبار يثبت إن التغيير شغال (محاكاة الهجوم تاني). والمراجعة الدورية بتتابع البنود المفتوحة.',
      en: 'Each lesson becomes a tracked task: the change, an owner, a due date, and a test that proves the change works (re-running the emulation). A periodic review follows the open items.'
    }
  },
  payload: {
    label: { ar: 'مخرجات المراجعة', en: 'review output' },
    value: 'تقرير فقط',
    presets: [
      { label: { ar: 'تقرير فقط', en: 'report only' }, value: 'تقرير فقط' },
      { label: { ar: 'بنود بلا مالك', en: 'items, no owner' }, value: 'بنود بلا مالك' },
      { label: { ar: 'بنود بمالك واختبار', en: 'items owned and tested' }, value: 'بنود بمالك واختبار' }
    ]
  },
  metrics: [
    { key: 'items', label: { ar: 'بنود', en: 'items' } },
    { key: 'done', label: { ar: 'اتنفّذ', en: 'done' } },
    { key: 'code', label: { ar: 'بعد 6 شهور', en: '6 months later' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var report = /تقرير فقط/.test(t), noowner = /بلا مالك/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'review  INC-2291  ·  output: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (report) {
        lines.push({ k: 'log', t: 'meeting 55 min  ·  document produced  ·  no items, no owners' });
        lines.push({ k: 'res', t: 'same attack path available  ·  same missing rule  ·  same backup gap' });
        lines.push({ k: 'log', t: '+6 months  incident INC-3312: same entry, same technique, 9 hosts' });
        verdict = { ok: true, text: { ar: 'تقرير بلا تغيير: نفس الحادث رجع أكبر.', en: 'A report with no change: the same incident returned larger.' } };
        state = [{ k: 'items', v: '0' }, { k: 'control_changed', v: 'none' }, { k: 'repeat', v: 'yes, 6 months later' }];
        metrics = { items: '0', done: '0', code: 'repeated' };
      } else {
        lines.push({ k: 'log', t: 'meeting  ·  7 items written  ·  none has an owner or a date' });
        lines.push({ k: 'res', t: '3 items quietly dropped  ·  4 still open at the next review, unassigned' });
        verdict = { ok: true, text: { ar: 'بنود بلا مالك: نصها بينسى.', en: 'Items without owners: half are forgotten.' } };
        state = [{ k: 'items', v: '7' }, { k: 'owned', v: '0' }, { k: 'closed', v: '3 dropped' }];
        metrics = { items: '7', done: '0', code: 'stalled' };
      }
    } else {
      lines.push({ k: 'log', t: 'item 1  add DET-0180 (lsass access)  ·  owner: detection eng  ·  due 5 Jan  ·  test: emulation' });
      lines.push({ k: 'log', t: 'item 2  remove standing admin from 14 accounts  ·  owner: IAM  ·  due 9 Jan' });
      lines.push({ k: 'log', t: 'item 3  quarterly restore test of the offline backup  ·  owner: infra  ·  due 31 Jan' });
      lines.push({ k: 'res', t: '5 items, all owned and dated  ·  tracked in the ticket system with a review date' });
      lines.push({ k: 'log', t: 'verify  item 1 tested: emulation now alerts in 3s  ·  item 2 verified by an access report' });
      lines.push({ k: 'siem   coverage board: T1003.001 covered, T1078 narrowed' });
      verdict = { ok: false, text: { ar: 'كل درس بقى تغييرًا متحقَّقًا منه، والخريطة اتحدّثت.', en: 'Every lesson became a verified change, and the coverage map updated.' } };
      state = [
        { k: 'items', v: '5, owned and dated' },
        { k: 'verified', v: '2 by re-test' },
        { k: 'repeat_path', v: 'closed' },
        { k: 'next_review', v: 'scheduled' }
      ];
      metrics = { items: '5', done: '5', code: 'closed' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 58 — مطابقة مؤشرات الاختراق: القيمة في العمر لا في العدد.
// الفكرة: قائمة مؤشرات (IOC) قديمة بتولّد تنبيهات على بنية تحتية ماتت من شهور.
// المحطة بتوريك إزاي عمر المؤشر وثقته بيحددوا قيمته.
SEC.define({
  num: 58, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'مؤشرات الاختراق: القيمة في العمر مش في العدد', en: 'IOCs: value is in the age, not the count' },
  subtitle: { ar: 'عنوان IP مات من 90 يوم', en: 'an IP that died 90 days ago' },
  card: {
    ar: 'قائمة فيها مليون مؤشر مش قوة. عنوان IP بيتبدّل في أيام، والاسم النطاق في أسابيع، والبصمة (hash) بتعيش أطول. المحطة بتوريك إزاي توزن القيمة.',
    en: 'A million-indicator list is not strength. An IP address changes in days, a domain in weeks, and a hash lives longer. This station shows how to weigh the value.'
  },
  fact: {
    ar: 'المؤشر بيتوصف بثلاثة: <b>النوع</b> (IP، نطاق، hash، نمط سلوك)، <b>العمر</b> (إمتى اتشاف)، و<b>الثقة</b> (من مين). مؤشر IP عمره 90 يومًا ثقته بتنزل بسرعة، والـhash بيفضل مفيد. و<b>المؤشر السلوكي</b> (نمط) بيعيش أطول من أي مؤشر ثابت.',
    en: 'An indicator has three properties: <b>type</b> (IP, domain, hash, behaviour pattern), <b>age</b> (when it was seen) and <b>confidence</b> (who reported it). A 90-day-old IP loses confidence fast while a hash stays useful. A <b>behavioural indicator</b> outlives any static one.'
  },
  tryThis: {
    ar: 'جرّب القوائم الثلاثة وشوف نسبة التنبيهات الحقيقية. بعدها فعّل الدفاع: المؤشرات بتتقادم تلقائيًا، والسلوك بياخد الأولوية.',
    en: 'Try the three lists and watch the true-positive ratio. Then switch the defence on: indicators age out automatically and behaviour takes priority.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> قائمة مؤشرات ثابتة بتتقادم من يوم ما تتكتب. <b>تقادم تلقائي + ثقة + كشف سلوكي</b> هو اللي بيفضل شغال بعد شهور.',
    en: '<b>Takeaway:</b> a static indicator list decays from the day it is written. <b>Automatic aging + confidence + behavioural detection</b> is what still works months later.'
  },
  source: { label: 'MITRE ATT&CK T1071 — Application Layer Protocol', url: 'https://attack.mitre.org/techniques/T1071/' },
  mitre: 'T1071',
  target: {
    name: { ar: 'منصة مطابقة المؤشرات', en: 'The IOC matching platform' },
    url: 'ti://match',
    stack: { ar: 'قائمة مؤشرات بلا تواريخ', en: 'an indicator list with no dates' },
    holds: { ar: 'كل اتصال خارجي في الشبكة', en: 'every outbound connection in the network' }
  },
  control: {
    name: { ar: 'تقادم تلقائي وثقة موزونة', en: 'Automatic aging and weighted confidence' },
    layer: { ar: 'طبقة الاستخبارات', en: 'the intelligence layer' },
    how: {
      ar: 'كل مؤشر بياخد تاريخ انتهاء حسب نوعه (IP: 14 يومًا، نطاق: 30، hash: 180)، والدرجة بتتوزن بالثقة والمصدر، والكشف السلوكي شغال جانب المؤشرات مش بدلها.',
      en: 'Each indicator gets an expiry by type (IP: 14 days, domain: 30, hash: 180), the score is weighted by confidence and source, and behavioural detection runs alongside the indicators, not instead of them.'
    }
  },
  payload: {
    label: { ar: 'قائمة المؤشرات', en: 'indicator list' },
    value: 'كل المؤشرات بلا تواريخ',
    presets: [
      { label: { ar: 'كل المؤشرات بلا تواريخ', en: 'all indicators, no dates' }, value: 'كل المؤشرات بلا تواريخ' },
      { label: { ar: 'IP فقط', en: 'IPs only' }, value: 'IP فقط' },
      { label: { ar: 'مؤشرات مع تقادم', en: 'indicators with aging' }, value: 'مؤشرات مع تقادم' }
    ]
  },
  metrics: [
    { key: 'hits', label: { ar: 'مطابقات', en: 'hits' } },
    { key: 'true', label: { ar: 'حقيقية', en: 'true' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var noDate = /بلا تواريخ/.test(t), ipOnly = /IP فقط/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'match  list=feed-A  entries=1240000  ·  traffic=egress 24h' });

    if (!p.defended) {
      if (noDate) {
        lines.push({ k: 'log', t: 'hit  203.0.113.44  (first seen 91 days ago, still listed)  ·  now a parking page' });
        lines.push({ k: 'log', t: 'hit  cdn-shared.example  (shared hosting, 4k customers behind it)' });
        lines.push({ k: 'res', t: 'hits 1840  ·  true positives 3  ·  analyst time burned: 6 hours' });
        lines.push({ k: 'note', t: { ar: 'المؤشر مات، والقائمة لسه بتنبّه عليه. المؤشر اللي بلا تاريخ بلا قيمة.', en: 'The indicator is dead and the list still alerts on it. An indicator with no date has no value.' } });
        verdict = { ok: true, text: { ar: 'قائمة ضخمة، قيمة شبه صفر.', en: 'A huge list, almost zero value.' } };
        state = [{ k: 'entries', v: '1,240,000' }, { k: 'hits', v: '1840' }, { k: 'true_positives', v: '3' }, { k: 'aged_out', v: '0' }];
        metrics = { hits: '1840', true: '3', code: 'noise' };
      } else {
        lines.push({ k: 'log', t: 'hit  egress → 203.0.113.44  (IP only, reputation: unknown now)' });
        lines.push({ k: 'res', t: 'hits 240  ·  true positives 11  ·  still 95% noise' });
        lines.push({ k: 'note', t: { ar: 'العناوين وحدها بتتبدّل أسرع من أي قائمة. النطاقات والـhashes بتدّي إشارة أطول.', en: 'IPs alone rotate faster than any list. Domains and hashes give a longer signal.' } });
        verdict = { ok: true, text: { ar: 'تحسّن طفيف، لكن الضوضاء لسه عالية.', en: 'A small improvement, but noise is still high.' } };
        state = [{ k: 'entries', v: 'IPs only' }, { k: 'hits', v: '240' }, { k: 'true_positives', v: '11' }];
        metrics = { hits: '240', true: '11', code: 'partial' };
      }
    } else {
      lines.push({ k: 'log', t: 'aging  ip: 14d  domain: 30d  hash: 180d  ·  confidence weighted by source' });
      lines.push({ k: 'log', t: 'expired  1,182,000 entries dropped (older than their type window)' });
      lines.push({ k: 'res', t: 'active 58,000 entries  ·  hits 26  ·  true positives 21' });
      lines.push({ k: 'log', t: 'behaviour  pattern: office → hidden script → bare IP  ·  independent of any indicator' });
      lines.push({ k: 'siem  hits routed with confidence and age shown; low-confidence hits go to a watchlist, not a case' });
      verdict = { ok: false, text: { ar: 'قائمة أصغر وأدق، والسلوك شغال جانبها.', en: 'A smaller, sharper list, with behaviour running alongside.' } };
      state = [
        { k: 'active_entries', v: '58,000 (aged)' },
        { k: 'hits', v: '26' },
        { k: 'true_positives', v: '21' },
        { k: 'behaviour_rule', v: 'on, indicator-independent' }
      ];
      metrics = { hits: '26', true: '21', code: 'sharp' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 52 — تحليل السجلات: قراءة أثر الاختراق.
// الفكرة: المهاجم بيسيب أثر في السجل حتى لو مسح الملفات. المحطة دي بتوريك إزاي تقرا
// الخط الزمني وتستخرج القصة: من مين، بأي حساب، إمتى، وبأي ترتيب.
SEC.define({
  num: 52, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'تحليل السجلات: قراءة أثر الاختراق', en: 'Log analysis: reading the trail of a compromise' },
  subtitle: { ar: 'خط زمني من أربعة مصادر مختلفة', en: 'A timeline built from four different sources' },
  card: {
    ar: 'نفس الحدث بيتكتب في أكتر من سجل: الدومين، الـVPN، الوكيل، والجهاز. التحليل هو إنك تجمّعهم في خط زمني واحد وتشوف التسلسل اللي مش طبيعي.',
    en: 'The same event lands in more than one log: domain, VPN, proxy, endpoint. Analysis means joining them into one timeline and spotting the sequence that is not normal.'
  },
  fact: {
    ar: 'كل سجل لوحده مش كفاية: الدومين شاف فشل دخول، الـVPN شاف مصدرًا غريبًا، الوكيل شاف تنزيلًا، والجهاز شاف تنفيذًا. <b>الخط الزمني الموحّد</b> هو اللي بيربطهم. وفي كتير من الحوادث الحقيقية بيبقى فيه <b>فجوة</b>: سجل مش موصول أصلًا، أو منطقة زمنية مختلفة.',
    en: 'One log alone is not enough: the domain saw failures, the VPN saw a foreign source, the proxy saw a download, the endpoint saw execution. The <b>unified timeline</b> ties them together. Many real incidents also have a <b>gap</b>: a log that was never collected, or a mismatched timezone.'
  },
  tryThis: {
    ar: 'اختر مصدرًا واحدًا وشوف التحليل بيوصل لإيه. بعدها فعّل الدفاع: كل المصادر موصولة بساعة موحّدة، فالتسلسل بيبان كامل.',
    en: 'Pick a single source and see how far the analysis gets. Then switch the defence on: every source is connected on one clock, so the sequence is complete.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الكشف بيعتمد على <b>تغطية السجلات</b> قبل أي قاعدة. سجل ناقص = منطقة عمياء، وساعة غلط = تسلسل مقلوب.',
    en: '<b>Takeaway:</b> detection depends on <b>log coverage</b> before any rule. A missing log is a blind spot, and a wrong clock reverses the sequence.'
  },
  source: { label: 'NIST SP 800-92 — Guide to Computer Security Log Management', url: 'https://csrc.nist.gov/pubs/sp/800/92/final' },
  mitre: 'T1070',
  target: {
    name: { ar: 'بيانات السجلات — 24 ساعة', en: 'Log data — the last 24 hours' },
    url: 'siem://search?last=24h',
    stack: { ar: 'أربعة مصادر، ساعة موحّدة', en: 'four sources, one clock' },
    holds: { ar: 'كل حدث دخول وتنزيل وتنفيذ', en: 'every sign-in, download and execution' }
  },
  control: {
    name: { ar: 'تغطية كاملة بساعة موحّدة', en: 'Full coverage on one clock' },
    layer: { ar: 'طبقة السجلات', en: 'the logging layer' },
    how: {
      ar: 'كل المصادر (دومين، VPN، وكيل، جهاز، سحابة) بتتبعت لـSIEM بـNTP موحّد ومنطقة زمنية واحدة، وفيه تنبيه لو مصدر وقف يبعت.',
      en: 'Every source (domain, VPN, proxy, endpoint, cloud) ships to the SIEM on synchronized NTP and a single timezone, with an alert if a source stops sending.'
    }
  },
  payload: {
    label: { ar: 'المصادر الموصولة', en: 'connected sources' },
    value: 'الدومين + VPN + الوكيل + الجهاز',
    presets: [
      { label: { ar: 'الدومين فقط', en: 'domain only' }, value: 'الدومين فقط' },
      { label: { ar: 'الدومين + VPN', en: 'domain + VPN' }, value: 'الدومين + VPN' },
      { label: { ar: 'الأربعة كلهم', en: 'all four' }, value: 'الدومين + VPN + الوكيل + الجهاز' }
    ]
  },
  metrics: [
    { key: 'events', label: { ar: 'أحداث مرتبطة', en: 'linked events' } },
    { key: 'gaps', label: { ar: 'فجوات', en: 'gaps' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var dom = /الدومين|domain/i.test(t), vpn = /VPN/i.test(t), proxy = /الوكيل|proxy/i.test(t), ep = /الجهاز|endpoint/i.test(t);
    var count = [dom, vpn, proxy, ep].filter(Boolean).length;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'search  index=auth OR proxy OR endpoint  ·  window 24h  ·  user=m.salem' });

    if (!p.defended) {
      if (count <= 1) {
        lines.push({ k: 'log', t: 'auth     01:12  failed sign-in x9  src 203.0.113.44  user m.salem' });
        lines.push({ k: 'log', t: 'auth     01:14  success  src 203.0.113.44  mfa: push accepted' });
        lines.push({ k: 'res', t: 'timeline stops here — proxy and endpoint logs are not collected' });
        lines.push({ k: 'note', t: { ar: 'عرفت إن فيه دخول ناجح من مصدر غريب، لكن مش عارف بعدها نزّل إيه أو شغّل إيه. الفجوة دي هي اللي بتوقف التحقيق.', en: 'You know a foreign source signed in successfully, but not what it downloaded or ran next. That gap is where the investigation stops.' } });
        verdict = { ok: true, text: { ar: 'التغطية ناقصة: التحقيق واقف عند أول خطوة.', en: 'Coverage is incomplete: the investigation stops at the first step.' } };
        state = [{ k: 'sources', v: count + ' of 4' }, { k: 'linked_events', v: '11' }, { k: 'attacker_next_step', v: 'unknown' }];
        metrics = { events: '11', gaps: '3', code: 'blind' };
      } else {
        lines.push({ k: 'log', t: 'auth     01:12  failed sign-in x9  src 203.0.113.44  user m.salem' });
        lines.push({ k: 'log', t: 'auth     01:14  success  src 203.0.113.44  mfa: push accepted' });
        lines.push({ k: 'log', t: 'proxy    01:19  GET http://203.0.113.44/u.hta  → 200  (u.hta 4 KB)' });
        lines.push({ k: 'log', t: 'endpoint 01:20  mshta.exe spawned by explorer.exe  ·  child: powershell -w hidden' });
        lines.push({ k: 'log', t: 'endpoint 01:21  powershell → outbound 203.0.113.44:443  ·  persistence: HKCU\\…\\Run\\Updater' });
        lines.push({ k: 'res', t: 'timeline 6 linked events  ·  first: 01:12  ·  last: 01:21  ·  gap: 00:00' });
        lines.push({ k: 'note', t: { ar: 'القصة بقت كاملة: رش كلمات سر، دخول، تنزيل، تنفيذ، استمرارية. كل خطوة ليها وقت ومصدر.', en: 'The story is complete: password spraying, sign-in, download, execution, persistence. Every step has a time and a source.' } });
        verdict = { ok: false, text: { ar: 'الخط الزمني كامل من أول محاولة لآخر خطوة.', en: 'The timeline runs from the first attempt to the last step.' } };
        state = [{ k: 'sources', v: '4 of 4' }, { k: 'linked_events', v: '6' }, { k: 'first_seen', v: '01:12' }, { k: 'last_seen', v: '01:21' }];
        metrics = { events: '6', gaps: '0', code: 'complete' };
      }
    } else {
      lines.push({ k: 'log', t: 'health  all 4 sources reporting  ·  ntp offset < 40ms  ·  timezone UTC normalized' });
      lines.push({ k: 'log', t: 'auth     01:12  failed sign-in x9  src 203.0.113.44  user m.salem' });
      lines.push({ k: 'log', t: 'auth     01:14  success  src 203.0.113.44  mfa: push accepted  ·  device unknown' });
      lines.push({ k: 'log', t: 'proxy    01:19  GET http://203.0.113.44/u.hta  → 200  ·  category: uncategorized' });
      lines.push({ k: 'log', t: 'endpoint 01:20  mshta.exe → powershell -w hidden  ·  sysmon EID 1  ·  parent explorer.exe' });
      lines.push({ k: 'siem     rule DET-0114 (failure burst) + DET-0203 (office spawning script) fired  ·  case opened automatically' });
      lines.push({ k: 'res', t: 'case INC-2291  ·  timeline exported with 6 events and source per event' });
      verdict = { ok: false, text: { ar: 'التغطية كاملة والساعة موحّدة: القصة اتجمعت آليًا واتحوّلت لحادث.', en: 'Coverage is complete and the clock is unified: the story assembled automatically into an incident.' } };
      state = [
        { k: 'sources', v: '4 of 4, healthy' },
        { k: 'clock', v: 'NTP, offset < 40ms' },
        { k: 'case', v: 'INC-2291 (auto-opened)' },
        { k: 'evidence', v: '6 events, each with source' }
      ];
      metrics = { events: '6', gaps: '0', code: 'case opened' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

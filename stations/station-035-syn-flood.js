// المحطة 35 — SYN flood: نصف اتصال بيملأ الطابور.
// الفكرة: كل SYN بيفتح نصف اتصال وينتظر. لو مبعتش ACK، الطابور بيتملاء والخدمة بتتوقف.
// الدفاع: SYN cookies (بدون طابور) + حد للمعدل + حماية على الحافة.
SEC.define({
  num: 35, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'SYN flood: نصف اتصال بيمنع الاتصالات', en: 'SYN flood: half a connection blocks them all' },
  subtitle: { ar: 'طابور النصف مفتوح', en: 'the half-open queue' },
  card: {
    ar: 'كل SYN بيفتح مدخلًا في طابور الاتصالات وينتظر ACK. لو بعتت آلاف SYN من عناوين مزوّرة، الطابور بيمتلئ والاتصالات الحقيقية بتترفض.',
    en: 'Each SYN takes a slot in the connection queue and waits for an ACK. Send thousands from spoofed addresses and the queue fills, so real connections are refused.'
  },
  fact: {
    ar: 'المصافحة بتبدأ بـSYN، والخادم بيرد SYN-ACK ويحجز مكانًا لحد ما يجي ACK. الطابور ده محدود (backlog). لو المصدر مزوّر، الـACK ما بيجيش أبدًا، والمكان بيفضل محجوزًا لحد انتهاء المدة. النتيجة: الخدمة موجودة، بس مش قادرة تقبل أحدًا.',
    en: 'The handshake starts with SYN; the server replies SYN-ACK and reserves a slot until the ACK arrives. That backlog is finite. With a spoofed source the ACK never comes, and the slot stays taken until it times out. The service is alive and unable to accept anyone.'
  },
  tryThis: {
    ar: 'زوّد عدد الـSYN في الثانية وشوف الطابور بيمتلئ. بعدها فعّل الدفاع: SYN cookies بتلغي الحجز أصلًا، وحد المعدل بيمنع التدفق.',
    en: 'Raise SYNs per second and watch the queue fill. Then switch the defence on: SYN cookies remove the reservation entirely, and a rate limit stops the flood.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> <b>SYN cookies</b> بتخلّي الخادم ما يحجزش قبل اكتمال المصافحة، و<b>حد المعدل</b> على الحافة بيمنع التدفق. المراقبة: نسبة النصف مفتوح مقابل المكتمل.',
    en: '<b>Takeaway:</b> <b>SYN cookies</b> stop the server reserving anything before the handshake completes, and a <b>rate limit</b> at the edge stops the flood. Watch the ratio of half-open to completed connections.'
  },
  source: { label: 'MITRE ATT&CK T1498 — Network Denial of Service', url: 'https://attack.mitre.org/techniques/T1498/' },
  mitre: 'T1498',
  target: {
    name: { ar: 'موقع المتجر — موازن التحميل', en: 'Shop front — load balancer' },
    url: 'https://shop.example:443',
    stack: { ar: 'backlog 512، بدون SYN cookies، بدون حد معدل', en: 'backlog of 512, no SYN cookies, no rate limit' },
    holds: { ar: 'قبول كل زوار المتجر', en: 'accepting every visitor to the shop' }
  },
  control: {
    name: { ar: 'SYN cookies + حد للمعدل على الحافة', en: 'SYN cookies + edge rate limiting' },
    layer: { ar: 'طبقة الشبكة', en: 'the network layer' },
    how: {
      ar: 'مع SYN cookies الخادم بيحسب حالة الاتصال من الحقول نفسها بدل ما يحجز مكانًا، فما فيش طابور يتملّى. وحد المعدل لكل IP على الحافة بيمنع التدفق من الأساس.',
      en: 'With SYN cookies the server derives connection state from the packet fields instead of reserving a slot, so no queue fills. Per-IP rate limiting at the edge stops the flood at the source.'
    }
  },
  knob: {
    label: { ar: 'SYN في الثانية', en: 'SYNs per second' },
    min: 10, max: 500000, step: 10, value: 120000
  },
  metrics: [
    { key: 'backlog', label: { ar: 'طابور النصف مفتوح', en: 'half-open queue' } },
    { key: 'ok', label: { ar: 'اتصالات حقيقية', en: 'real connections' } },
    { key: 'state', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var rate = p.knob == null ? 120000 : p.knob;
    var over = rate > 20000;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: rate + ' SYN/s from 8,400 spoofed sources → 443/tcp' });

    if (!p.defended) {
      if (over) {
        lines.push({ k: 'log', t: 'kernel  backlog 512 full  ·  syn queue overflow  ·  SYN-ACK retries exhausted' });
        lines.push({ k: 'res', t: 'client  connect: timeout after 30 s  (real users cannot open a session)' });
        lines.push({ k: 'log', t: 'monitor  99.8% of connections half-open  ·  completed 0.2%' });
        lines.push({ k: 'note', t: { ar: 'الخادم شغّال ومش قادر يقبل حد. الأثر مش اختراق، الأثر توقّف الخدمة — والزوار مش عارفين السبب.', en: 'The server is running and cannot accept anyone. The effect is not compromise but outage, and visitors cannot tell why.' } });
        verdict = { ok: true, text: { ar: 'الخدمة اتعطّلت: الطابور اتملّى من اتصالات ناقصة.', en: 'The service went down: the queue filled with incomplete connections.' } };
        state = [
          { k: 'rate', v: rate + ' SYN/s' },
          { k: 'backlog', v: '512 / 512 (full)' },
          { k: 'half_open', v: '99.8%' },
          { k: 'real_users', v: 'timeout' },
          { k: 'syn_cookies', v: 'disabled' }
        ];
        metrics = { backlog: '512/512', ok: '0', state: 'down' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  backlog 214/512' });
        verdict = { ok: false, text: { ar: 'المعدل ده تحت سعة الطابور: الخدمة شغالة.', en: 'This rate stays under the backlog: the service is fine.' } };
        state = [{ k: 'rate', v: rate + ' SYN/s' }, { k: 'backlog', v: '214 / 512' }];
        metrics = { backlog: '214/512', ok: 'yes', state: 'up' };
      }
    } else {
      lines.push({ k: 'log', t: 'sysctl  net.ipv4.tcp_syncookies=1  ·  net.ipv4.tcp_max_syn_backlog=4096' });
      lines.push({ k: 'log', t: 'edge    rate limit 200 SYN/s per source /24 → excess dropped' });
      lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  real users served normally (backlog 3/4096)' });
      lines.push({ k: 'log', t: 'siem    rule 5110: SYN rate anomaly from 8,400 sources → scrub engaged' });
      lines.push({ k: 'note', t: { ar: 'مفيش حجز أصلًا: الحالة بتتحسب من الحقول. والحد على الحافة شال أغلب التدفق قبل ما يوصل.', en: 'Nothing is reserved: state is derived from the packet fields, and the edge limit dropped most of the flood before it arrived.' } });
      verdict = { ok: false, text: { ar: 'الخدمة مستمرة: SYN cookies بتمنع الطابور، والحد بيقلّل التدفق.', en: 'The service stays up: SYN cookies remove the queue and the limit cuts the flood.' } };
      state = [
        { k: 'syn_cookies', v: 'enabled' },
        { k: 'backlog', v: '4096 (and unused)' },
        { k: 'edge_limit', v: '200 SYN/s per /24' },
        { k: 'real_users', v: 'served' }
      ];
      metrics = { backlog: '3/4096', ok: 'yes', state: 'up' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

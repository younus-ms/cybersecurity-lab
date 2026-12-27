// المحطة 36 — هجوم تضخيم: طلب صغير، رد ضخم.
// الفكرة: بروتوكولات UDP بترد برد أكبر من الطلب، وبعنوان مصدر مزوّر.
// الدفاع: حجب UDP المكشوف على الحافة، وBCP38 ضد تزوير المصدر، وحماية DDoS.
SEC.define({
  num: 36, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'التضخيم: طلب 60 بايت، رد 3,000', en: 'Amplification: a 60-byte request, a 3,000-byte reply' },
  subtitle: { ar: 'بتضرب شخصًا تالتًا', en: 'you hit a third party' },
  card: {
    ar: 'تطلب من خدمة UDP عامة ردًا كبيرًا، والعنوان المصدر هو عنوان الضحية. الضحية بتستقبل ردودًا بحجم أكبر 50 مرة من اللي بعتّه.',
    en: 'Ask a public UDP service for a large reply with the victim as the source. The victim receives replies fifty times bigger than what you sent.'
  },
  fact: {
    ar: 'التضخيم بيعتمد على شيئين: بروتوكول بيرد برد أكبر (<code>DNS ANY</code>، <code>NTP monlist</code>، memcached)، وتزوير المصدر UDP (ممكن لأن UDP بلا مصافحة). عامل التضخيم في memcached وصل لأكثر من 50,000 مرة في هجمات 2018، وواحد من أكبر الهجمات المنشورة وصل 1.7 تيرابت/ثانية.',
    en: 'Amplification needs two things: a protocol that answers with more than it receives (<code>DNS ANY</code>, <code>NTP monlist</code>, memcached) and UDP source spoofing, which works because UDP has no handshake. memcached amplification exceeded 50,000x in the 2018 attacks, and one of the largest published attacks reached 1.7 Tbps.'
  },
  tryThis: {
    ar: 'بدّل الخدمة وشوف عامل التضخيم. بعدها فعّل الدفاع: الخدمات المكشوفة مقفولة، وBCP38 بيمنع تزوير المصدر من شبكتك، وحماية DDoS بتصفّي.',
    en: 'Switch the service and watch the amplification factor. Then switch the defence on: exposed services are closed, BCP38 blocks spoofing from your own network, and DDoS protection scrubs.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> التضخيم بيشتغل لأن مصدر UDP مش متحقق منه. <b>BCP38</b> (منع الخروج بعنوان مزوّر) و<b>حجب الخدمات المكشوفة</b> و<b>تصفية الحافة</b> بيمنعوا الهجوم من الأساس.',
    en: '<b>Takeaway:</b> amplification works because UDP sources are unverified. <b>BCP38</b> (no spoofed egress), <b>closing exposed services</b> and <b>edge scrubbing</b> remove the conditions it needs.'
  },
  source: { label: 'CISA — UDP-Based Amplification Attacks', url: 'https://www.cisa.gov/news-events/alerts/2018/03/06/udp-based-amplification-attacks' },
  mitre: 'T1498.002',
  target: {
    name: { ar: 'موقع المتجر — نطاقه العام', en: 'Shop front — its public domain' },
    url: 'https://shop.example',
    stack: { ar: 'الشركة بتشغّل محلّل DNS مكشوف للعالم، ومصدر UDP مش متحقق منه', en: 'the company runs an open DNS resolver and does not verify UDP egress' },
    holds: { ar: 'قابلية الوصول للموقع لكل الزوار', en: 'reachability of the site for every visitor' }
  },
  control: {
    name: { ar: 'حجب الخدمات المكشوفة + BCP38 + تصفية', en: 'Close exposed services + BCP38 + scrubbing' },
    layer: { ar: 'طبقة الحافة', en: 'the edge layer' },
    how: {
      ar: 'المحلّل بقى <code>recursion no</code> ومش بيرد على الإنترنت العام، وNTP وmemcached مقفولين على الحافة. وBCP38 بيمنع أي حزمة تخرج من الشبكة بعنوان مصدر مش بتاعها. وتصفية الحافة بتميّز الردود الضخمة.',
      en: 'The resolver answers only its own clients (<code>recursion no</code>), NTP and memcached are closed at the edge, BCP38 stops any packet leaving with a source it does not own, and edge scrubbing spots the oversized replies.'
    }
  },
  payload: {
    label: { ar: 'البروتوكول المستخدم', en: 'the protocol used' },
    value: 'DNS ANY',
    presets: [
      { label: { ar: 'DNS ANY', en: 'DNS ANY' }, value: 'DNS ANY' },
      { label: { ar: 'NTP monlist', en: 'NTP monlist' }, value: 'NTP monlist' },
      { label: { ar: 'memcached', en: 'memcached' }, value: 'memcached' }
    ]
  },
  metrics: [
    { key: 'factor', label: { ar: 'عامل التضخيم', en: 'amplification' } },
    { key: 'gbps', label: { ar: 'الحجم', en: 'volume' }, unit: { ar: 'جيجابت/ث', en: 'Gbps' } },
    { key: 'state', label: { ar: 'حالة الموقع', en: 'site state' } }
  ],
  run: function (p) {
    var proto = (p.payload || 'DNS ANY').trim();
    var f = /memcached/i.test(proto) ? 51000 : /NTP/i.test(proto) ? 556 : 54;
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: '60-byte UDP request to an open ' + proto + ' service, source spoofed as the victim' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'reflector  reply ' + (60 * f).toLocaleString('en-US') + ' bytes → victim  (factor ' + f.toLocaleString('en-US') + 'x)' });
      lines.push({ k: 'log', t: 'botnet  4,200 reflectors × 8,000 req/s  →  ' + Math.round(4200 * 8000 * 60 * f / 1e9) + ' Gbps at the victim' });
      lines.push({ k: 'res', t: 'victim  upstream saturated  ·  site unreachable for 41 minutes' });
      lines.push({ k: 'note', t: { ar: 'المهاجم بعت بايتات قليلة؛ الضحية استقبلت أحجامًا هائلة. والعنوان اللي ظاهر في الهجوم هو عنوان الضحية نفسه.', en: 'The attacker sent a few bytes; the victim received enormous volume, and the address visible in the attack is the victim\'s own.' } });
      verdict = { ok: true, text: { ar: 'الموقع اتعطّل بترافيك ' + Math.round(4200 * 8000 * 60 * f / 1e9) + ' جيجابت/ث، والمهاجم بعت أقل من 1% منه.', en: 'The site went down under ' + Math.round(4200 * 8000 * 60 * f / 1e9) + ' Gbps, of which the attacker sent under 1%.' } };
      state = [
        { k: 'protocol', v: proto },
        { k: 'request_size', v: '60 bytes' },
        { k: 'reply_size', v: (60 * f).toLocaleString('en-US') + ' bytes' },
        { k: 'amplification', v: f.toLocaleString('en-US') + 'x' },
        { k: 'reflectors', v: '4,200 open services' },
        { k: 'impact', v: 'site down 41 min' }
      ];
      metrics = { factor: f.toLocaleString('en-US') + 'x', gbps: String(Math.round(4200 * 8000 * 60 * f / 1e9)), state: 'down' };
    } else {
      lines.push({ k: 'log', t: 'edge     open resolvers: recursion disabled (REFUSED for outside clients)' });
      lines.push({ k: 'log', t: 'edge     udp/123 (NTP) and 11211 (memcached) blocked inbound at the border' });
      lines.push({ k: 'log', t: 'bcp38    outbound packets with a foreign source → dropped at the customer edge' });
      lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  site reachable, latency 38 ms' });
      lines.push({ k: 'note', t: { ar: 'الأدوات اللي بتضخّم مقفولة، والتزوير ممنوع عند المصدر، والترافيك الغريب بيتصفّى. الهجوم مش لاقي وسيلة نقل.', en: 'The amplifiers are closed, spoofing is blocked at the source, and odd traffic is scrubbed. The attack has no transport left.' } });
      verdict = { ok: false, text: { ar: 'مفيش تضخيم ممكن: لا خدمات مفتوحة ولا مصدر مزوّر.', en: 'No amplification possible: no open services, no spoofed source.' } };
      state = [
        { k: 'open_resolver', v: 'no (recursion refused)' },
        { k: 'ntp_memcached', v: 'blocked at the border' },
        { k: 'bcp38', v: 'enforced' },
        { k: 'site', v: 'reachable, 38 ms' }
      ];
      metrics = { factor: '—', gbps: '0', state: 'up' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

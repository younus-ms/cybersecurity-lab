// المحطة 28 — Kerberoasting: تطلب تذكرة خدمة وتكسرها بره الشبكة.
// الفكرة: أي مستخدم في الدومين يقدر يطلب TGS لأي SPN. التذكرة مشفّرة ببصمة حساب الخدمة،
// فتاخدها وتكسرها على جهازك — بدون أي تنبيه على السيرفر.
// الدفاع: حسابات خدمة مُدارة (gMSA)، كلمات 25+ حرفًا، AES بدل RC4، ومراقبة 4769.
SEC.define({
  num: 28, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'Kerberoasting: تذكرة خدمة تتكسر على جهازك', en: 'Kerberoasting: a service ticket you crack offline' },
  subtitle: { ar: 'طلب مشروع، كسر غير مشروع', en: 'a legitimate request, an offline break' },
  card: {
    ar: 'أي مستخدم في الدومين يقدر يطلب تذكرة خدمة لأي SPN. التذكرة متشفّرة بكلمة سر حساب الخدمة — فتاخدها بره وتكسرها بدون أي أثر على الشبكة.',
    en: 'Any domain user can request a service ticket for any SPN. The ticket is encrypted with the service account\'s password, so you take it off the network and crack it with no trace.'
  },
  fact: {
    ar: 'طلب TGS عملية عادية: المستخدم بيقدّم تذكرة الدخول ويطلب تذكرة لخدمة معيّنة. الجزء المشفّر فيها مفتاحه بصمة حساب الخدمة — لو الحساب شغّال بكلمة سر قديمة أو RC4، الكسر بقى مسألة وقت على كارت شاشة. الاسم في السجل: <b>4769</b> بترميز RC4 (0x17).',
    en: 'Requesting a TGS is routine: the user presents a TGT and asks for a ticket to a named service. The encrypted part is keyed with the service account\'s hash, so if the account uses an old password or RC4, cracking is a matter of GPU time. In the log it appears as <b>4769</b> with RC4 encryption (0x17).'
  },
  tryThis: {
    ar: 'شغّل الهجوم: التذكرة اتطلبت والكسر تم بره الشبكة. بعدها فعّل الدفاع: الحساب بقى gMSA بكلمة 120 حرفًا وAES فقط، والقاعدة بترصد طلبات RC4.',
    en: 'Run the attack: the ticket is requested and cracked off-network. Then switch the defence on: the account becomes a gMSA with a 120-character password and AES only, and a rule watches for RC4 requests.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الحساب اللي بيشتغل بخدمة لازم <b>كلمة سر مستحيلة التخمين</b> — <b>gMSA</b> بيديرها الدومين — و<b>AES</b> بدل RC4، و<b>مراقبة 4769</b> بترميز RC4 بتحوّل الطلب لإنذار.',
    en: '<b>Takeaway:</b> a service account needs a <b>password no one can guess</b>, which means a <b>gMSA</b> the domain rotates, with <b>AES</b> instead of RC4, and <b>4769 monitoring</b> for RC4 to turn the request into an alert.'
  },
  source: { label: 'MITRE ATT&CK T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting', url: 'https://attack.mitre.org/techniques/T1558/003/' },
  mitre: 'T1558.003',
  target: {
    name: { ar: 'دومين الشركة — حساب خدمة SQL', en: 'Corporate domain — the SQL service account' },
    url: 'ldap://dc01.corp.example/CN=svc-sql',
    stack: { ar: 'حساب خدمة بكلمة 12 حرفًا، RC4 مسموح، SPN مسجّل', en: 'service account with a 12-character password, RC4 allowed, SPN registered' },
    holds: { ar: 'صلاحية قراءة قواعد بيانات الإنتاج على سيرفر SQL', en: 'read access to production databases on the SQL server' }
  },
  control: {
    name: { ar: 'gMSA + AES + مراقبة 4769', en: 'gMSA + AES + 4769 monitoring' },
    layer: { ar: 'إعداد الدومين والمراقبة', en: 'domain configuration and monitoring' },
    how: {
      ar: 'الحساب بقى <b>group Managed Service Account</b>: كلمة سر 120 حرفًا بيديرها الدومين وتتغيّر تلقائيًا. والتشفير <b>AES256</b> فقط، فأي طلب RC4 بيترفض. وقاعدة SIEM على 4769 بترميز 0x17.',
      en: 'The account becomes a <b>group Managed Service Account</b>: a 120-character password the domain rotates. Encryption is <b>AES256</b> only, so RC4 requests are refused, and a SIEM rule watches 4769 for 0x17.'
    }
  },
  payload: {
    label: { ar: 'الـSPN المطلوب', en: 'the SPN requested' },
    value: 'MSSQLSvc/sql01.corp.example:1433',
    presets: [
      { label: { ar: 'SQL', en: 'SQL' }, value: 'MSSQLSvc/sql01.corp.example:1433' },
      { label: { ar: 'ملفات', en: 'file share' }, value: 'cifs/fs01.corp.example' },
      { label: { ar: 'ويب', en: 'web' }, value: 'HTTP/intranet.corp.example' }
    ]
  },
  metrics: [
    { key: 'enc', label: { ar: 'تشفير التذكرة', en: 'ticket etype' } },
    { key: 'crack', label: { ar: 'وقت الكسر', en: 'crack time' } },
    { key: 'event', label: { ar: 'الحدث', en: 'event' } }
  ],
  run: function (p) {
    var spn = (p.payload || '').trim();
    var lines = [], verdict, state = [], metrics;
    var fast = /sql01|cifs\/fs01/i.test(spn);

    lines.push({ k: 'req', t: 'KRB_TGS_REQ  sname=' + spn + '  etype=rc4-hmac (0x17)' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'dc01  TGS issued to m.salem for ' + spn + '  ·  4769 audit success' });
      lines.push({ k: 'log', t: 'ticket  encrypted with svc-sql NT hash (RC4)  ·  export as .kirbi → hashcat -m 13100' });
      lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  svc-sql plaintext recovered: "SqlAdmin2021!"' });
      lines.push({ k: 'log', t: 'crack   11 minutes on one GPU (RC4, 12-char password from the seasonal pattern)' });
      lines.push({ k: 'note', t: { ar: 'الطلب كان مشروعًا تمامًا: أي مستخدم في الدومين يقدر يعمله. اللي مش مشروع إن التذكرة خرجت من الشبكة واتكسرت بره.', en: 'The request itself was entirely legitimate: any domain user can make it. What is not legitimate is the ticket leaving the network and being cracked outside.' } });
      verdict = { ok: true, text: { ar: 'التذكرة اتكسرت في 11 دقيقة، وكلمة سر حساب الخدمة ظهرت.', en: 'The ticket broke in eleven minutes and the service account password surfaced.' } };
      state = [
        { k: 'spn', v: spn },
        { k: 'etype', v: 'RC4-HMAC (0x17)' },
        { k: 'encrypted_with', v: 'svc-sql NT hash' },
        { k: 'crack_time', v: '11 min (1 GPU, rockyou + rules)' },
        { k: 'recovered', v: 'SqlAdmin2021!' },
        { k: 'detection', v: '4769 logged, no rule' }
      ];
      metrics = { enc: 'RC4', crack: '11 min', event: '4769' };
    } else {
      lines.push({ k: 'log', t: 'dc01  TGS request etype=rc4-hmac → REFUSED (AES256 required by policy)' });
      lines.push({ k: 'log', t: 'dc01  svc-sql is a gMSA: 120-char password, rotated by the domain every 30 days' });
      lines.push({ k: 'res', t: 'KRB_ERROR  ·  KDC_ERR_ETYPE_NOSUPP' });
      lines.push({ k: 'log', t: 'siem  rule 3140: 4769 with etype 0x17 → alert (no legitimate RC4 in this domain)' });
      lines.push({ k: 'note', t: { ar: 'التذكرة AES بس، والحساب مش بكلمة يختارها إنسان، فمفيش هاش مفيد يتكسر. والطلب نفسه بقى حدثًا مُنبَّهًا عليه.', en: 'The ticket is AES only and the account has no human-chosen password, so there is no useful hash to crack. The request itself is now an alerted event.' } });
      verdict = { ok: false, text: { ar: 'الطلب اترفض: AES إلزامي، وكلمة سر الحساب يديرها الدومين.', en: 'The request was refused: AES is mandatory and the password is domain-managed.' } };
      state = [
        { k: 'spn', v: spn },
        { k: 'account_type', v: 'gMSA (managed, 120 chars, rotated)' },
        { k: 'etype', v: 'AES256 only' },
        { k: 'crackable', v: 'no usable RC4 blob' },
        { k: 'alert', v: 'rule 3140 fired on the RC4 request' }
      ];
      metrics = { enc: 'AES256', crack: '—', event: '4769 alert' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

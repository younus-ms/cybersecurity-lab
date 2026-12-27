// المحطة 27 — Pass-the-hash: بتدخل بالبصمة نفسها بدون ما تعرف كلمة السر.
// الفكرة: NTLM بيتحقق من البصمة مباشرة، فسرقة بصمة من ذاكرة عملية بتكفي للدخول.
// الدفاع: Credential Guard، تعطيل NTLM، وحسابات محمية وتقسيم طبقي.
SEC.define({
  num: 27, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'Pass-the-hash: البصمة بتفتح من غير كلمة السر', en: 'Pass-the-hash: the hash opens the door without the password' },
  subtitle: { ar: 'NTLM ما بيسألش عن الكلمة', en: 'NTLM never asks for the password' },
  card: {
    ar: 'لو سرقت بصمة NTLM من ذاكرة عملية على جهاز مخترق، تقدر تدخل بيها على أجهزة تانية — من غير ما تكسرها ولا تعرف كلمة السر.',
    en: 'Steal an NTLM hash from a process on one compromised machine and you can sign in with it elsewhere, without cracking it and without knowing the password.'
  },
  fact: {
    ar: 'بروتوكول NTLM بيتحقق من استجابة مبنية على البصمة، فالبصمة نفسها بقت «بيانات اعتماد» قابلة لإعادة الاستخدام. الأدوات زي Mimikatz بتقراها من ذاكرة lsass. مفيش تخمين ولا كسر — إعادة استخدام مباشرة، وده اللي بيخلي الانتشار الجانبي سريع.',
    en: 'NTLM verifies a response computed from the hash, which makes the hash itself a reusable credential. Tools such as Mimikatz read it out of lsass memory. There is no guessing and no cracking, just direct reuse, which is what makes lateral movement fast.'
  },
  tryThis: {
    ar: 'شغّل الهجوم: بصمة اتقرأت من ذاكرة، ودخلت على سيرفر تاني. بعدها فعّل الدفاع: Credential Guard بيمنع قراءة lsass، وNTLM متعطّل، والحساب في مجموعة Protected Users.',
    en: 'Run the attack: a hash is read from memory and used on a second server. Then switch the defence on: Credential Guard blocks lsass access, NTLM is disabled, and the account sits in Protected Users.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> مع NTLM، <b>البصمة = كلمة السر</b>. الحل: <b>Kerberos فقط</b> وتعطيل NTLM، و<b>Credential Guard</b> لمنع قراءة الذاكرة، وحسابات إدارية مقسّمة على طبقات.',
    en: '<b>Takeaway:</b> with NTLM, <b>a hash is a password</b>. The fix: <b>Kerberos only</b> with NTLM disabled, <b>Credential Guard</b> to stop memory reads, and admin accounts split into tiers.'
  },
  source: { label: 'MITRE ATT&CK T1550.002 — Use Alternate Authentication Material: Pass the Hash', url: 'https://attack.mitre.org/techniques/T1550/002/' },
  mitre: 'T1550.002',
  target: {
    name: { ar: 'سيرفر الملفات — دخول إداري', en: 'File server — admin access' },
    url: 'smb://fs01.corp.example/ADMIN$',
    stack: { ar: 'دومين Windows، NTLM مفعّل، حسابات إدارة مشتركة بين المحطات', en: 'Windows domain, NTLM enabled, admin accounts reused across workstations' },
    holds: { ar: 'مشاركات الملفات وخدمات الإدارة على كل سيرفرات الدومين', en: 'file shares and admin services across the domain' }
  },
  control: {
    name: { ar: 'Kerberos فقط + Credential Guard + حماية الحسابات', en: 'Kerberos only + Credential Guard + protected accounts' },
    layer: { ar: 'طبقة المصادقة والذاكرة', en: 'authentication and memory' },
    how: {
      ar: 'تعطيل NTLM على الدومين (Kerberos فقط)، وCredential Guard بيعزل أسرار LSA في بيئة افتراضية ما بتقراهاش أدوات المستخدم، والحسابات الإدارية في Protected Users ومنفصلة طبقيًا عن محطات المستخدمين.',
      en: 'NTLM is disabled domain-wide (Kerberos only), Credential Guard isolates LSA secrets in a virtualised environment ordinary tooling cannot read, and admin accounts sit in Protected Users, separated by tier from user workstations.'
    }
  },
  payload: {
    label: { ar: 'البصمة المستخدمة', en: 'the hash used' },
    value: 'aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c',
    presets: [
      { label: { ar: 'بصمة من lsass', en: 'a hash from lsass' }, value: 'aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c' },
      { label: { ar: 'كلمة السر نفسها', en: 'the password itself' }, value: 'password' }
    ]
  },
  metrics: [
    { key: 'hosts', label: { ar: 'أجهزة اتفتحت', en: 'hosts reached' } },
    { key: 'crack', label: { ar: 'كسر مطلوب', en: 'cracking needed' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'outcome' } }
  ],
  run: function (p) {
    var h = (p.payload || '').trim();
    var isHash = /^[a-f0-9]{32}:[a-f0-9]{32}$/i.test(h);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /admin$  SMB2  NTLMSSP_AUTH  user=m.salem  ntowf=' + (isHash ? h.split(':')[1].slice(0, 16) + '…' : 'computed from password') });

    if (!p.defended) {
      if (isHash) {
        lines.push({ k: 'log', t: 'lsass  NTLM hash for CORP\\m.salem read from memory (mimikatz sekurlsa::logonpasswords)' });
        lines.push({ k: 'log', t: 'smb    NTLMSSP_AUTH accepted  ·  no password required by the protocol' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  ADMIN$ mounted on fs01, fs02, dc01' });
        lines.push({ k: 'log', t: '4624  logon type 3 (network) user=CORP\\m.salem  auth=NTLM' });
        lines.push({ k: 'note', t: { ar: 'مفيش كسر ولا تخمين: نفس البصمة اتبعتت كإثبات. أي جهاز بيقبل NTLM بيبقى هدفًا تاليًا.', en: 'No cracking and no guessing: the same hash was sent as proof. Any host that accepts NTLM is the next target.' } });
        verdict = { ok: true, text: { ar: 'البصمة فتحت 3 سيرفرات إدارية — بدون معرفة كلمة السر.', en: 'The hash opened three admin servers, with no knowledge of the password.' } };
        state = [
          { k: 'credential', v: 'NTLM hash (LM:NT)' },
          { k: 'source', v: 'lsass memory on WS-014' },
          { k: 'auth', v: 'NTLMSSP_AUTH accepted' },
          { k: 'reached', v: 'fs01, fs02, dc01 (admin shares)' },
          { k: 'event', v: '4624 type 3, auth=NTLM' }
        ];
        metrics = { hosts: '3', crack: '—', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  bad NTLM response' });
        lines.push({ k: 'note', t: { ar: 'ده نص كلمة سر مش بصمة: NTLM بيتحقق من البصمة، فالمدخل ده ما ينفعش. الحمولة الصح بصمة بصيغة LM:NT.', en: 'That is a password, not a hash. NTLM verifies the hash, so this input cannot work; the payload needs a hash in LM:NT form.' } });
        verdict = { ok: false, text: { ar: 'مدخل غير صالح: NTLM عايز بصمة.', en: 'Invalid input: NTLM wants a hash.' } };
        state = [{ k: 'input', v: 'not a hash' }];
        metrics = { hosts: '0', crack: '—', code: '401' };
      }
    } else {
      lines.push({ k: 'log', t: 'lsass  Credential Guard active → secrets in VBS enclave, sekurlsa returns nothing' });
      lines.push({ k: 'log', t: 'smb    NTLM disabled by policy (Kerberos only) → NTLMSSP_AUTH refused' });
      lines.push({ k: 'res', t: 'HTTP/1.1 401 Unauthorized  ·  STATUS_NOT_SUPPORTED (NTLM disabled)' });
      lines.push({ k: 'log', t: 'authz  CORP\\m.salem is in Protected Users → no NTLM, no delegation, no RC4' });
      lines.push({ k: 'note', t: { ar: 'مفيش بصمة تتقرأ، ومفيش بروتوكول يقبلها. الحساب الإداري ما ينفعش يستخدم على محطة مستخدم — وده اللي بيمنع إعادة الاستخدام.', en: 'There is no hash to read and no protocol to accept one. The admin account cannot be used on a user workstation, which is what stops reuse.' } });
      verdict = { ok: false, text: { ar: 'الطريقين مقفولين: مفيش بصمة تُسرق، وNTLM متعطّل.', en: 'Both paths are closed: no hash to steal, and NTLM is disabled.' } };
      state = [
        { k: 'lsass', v: 'Credential Guard (VBS) → unreadable' },
        { k: 'ntlm', v: 'disabled (Kerberos only)' },
        { k: 'account', v: 'Protected Users, tier 0 admin' },
        { k: 'logon', v: 'refused (STATUS_NOT_SUPPORTED)' }
      ];
      metrics = { hosts: '0', crack: '—', code: '401' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

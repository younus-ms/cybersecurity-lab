// المحطة 40 — RDP مكشوف على الإنترنت: محاولات دخول بلا توقف.
// الفكرة: RDP مباشر على الإنترنت بيستقبل ملايين محاولات، وبعضها ينجح بكلمة سر ضعيفة أو ثغرة.
// الدفاع: مفيش RDP على الإنترنت — بوابة VPN مع MFA ومحطة وسيطة، وNLA.
SEC.define({
  num: 40, cat: 'network', icon: SEC.ICON.network,
  title: { ar: 'RDP مكشوف: السيرفر بيتخبط عليه كل يوم', en: 'Exposed RDP: the server is knocked on every day' },
  subtitle: { ar: '3389 على الإنترنت', en: '3389 on the internet' },
  card: {
    ar: 'منفذ 3389 مفتوح للعالم. ملايين المحاولات من عناوين مختلفة، وبعضها بنجاح — وبعد النجاح، سطح المكتب الكامل بصلاحية الخادم.',
    en: 'Port 3389 open to the world. Millions of attempts from many addresses, and some succeed, after which it is a full desktop with the server\'s privileges.'
  },
  fact: {
    ar: 'RDP مكشوف بيجمع ثلاث مشاكل: كلمات سر ضعيفة بتتخمّن، وحسابات بدون MFA، وثغرات في الخدمة نفسها (BlueKeep في 2019 مثال). وأي دخول ناجح بيدي المهاجم سطح مكتب كامل — يعني مش مجرد بيانات، يعني تحكّم.',
    en: 'Exposed RDP combines three problems: guessable passwords, accounts without MFA, and vulnerabilities in the service itself (BlueKeep in 2019 being one). A successful sign-in gives the attacker a full desktop, which means control, not just data.'
  },
  tryThis: {
    ar: 'شغّل الهجوم وشوف المحاولات والدخول الناجح. بعدها فعّل الدفاع: 3389 مقفول من الإنترنت، والدخول عبر بوابة VPN بـMFA ثم محطة وسيطة.',
    en: 'Run the attack and watch the attempts and the successful sign-in. Then switch the defence on: 3389 closed from the internet, access through a VPN gateway with MFA, then a jump host.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ما تحطّش سطح مكتب على الإنترنت. <b>VPN + MFA</b>، وبعدها <b>محطة وسيطة</b>، و<b>NLA</b>، وقفل 3389 على الحافة. ده بيحوّل الهجوم من تلقائي لتلقائي ومستحيل.',
    en: '<b>Takeaway:</b> never put a desktop on the internet. <b>VPN with MFA</b>, then a <b>jump host</b>, with <b>NLA</b> and 3389 closed at the edge. That turns the attack from automated to automated and impossible.'
  },
  source: { label: 'MITRE ATT&CK T1133 — External Remote Services', url: 'https://attack.mitre.org/techniques/T1133/' },
  mitre: 'T1133',
  target: {
    name: { ar: 'سيرفر التطبيقات — سطح المكتب البعيد', en: 'Application server — remote desktop' },
    url: 'rdp://203.0.113.25:3389',
    stack: { ar: 'RDP مكشوف، NLA مطفأ، حساب إداري بكلمة سر موسمية', en: 'RDP exposed, NLA off, an admin account with a seasonal password' },
    holds: { ar: 'تحكّم كامل بالسيرفر والتطبيقات عليه', en: 'full control of the server and the applications on it' }
  },
  control: {
    name: { ar: 'مفيش RDP على الإنترنت + VPN/MFA + محطة وسيطة', en: 'No internet-facing RDP + VPN/MFA + jump host' },
    layer: { ar: 'طبقة الوصول البعيد', en: 'the remote access layer' },
    how: {
      ar: '3389 مقفول على الحافة تمامًا. الدخول عبر بوابة VPN بـ<b>MFA</b>، وبعدها محطة وسيطة (jump host) هي الوحيدة اللي بتكلّم السيرفرات، و<b>NLA</b> مفعّل، والحساب الإداري مقسّم طبقيًا.',
      en: 'Port 3389 is closed at the edge. Access goes through a VPN gateway with <b>MFA</b>, then a jump host is the only thing that talks to servers, with <b>NLA</b> on and the admin account tiered.'
    }
  },
  payload: {
    label: { ar: 'محاولة الدخول', en: 'the sign-in attempt' },
    value: 'xfreerdp /v:203.0.113.25 /u:Administrator /p:Summer2026!',
    presets: [
      { label: { ar: 'كلمة موسمية', en: 'seasonal password' }, value: 'xfreerdp /v:203.0.113.25 /u:Administrator /p:Summer2026!' },
      { label: { ar: 'كلمة قوية', en: 'a strong password' }, value: 'xfreerdp /v:203.0.113.25 /u:Administrator /p:kR8#vQ2!zL5@nM9' },
      { label: { ar: 'عبر VPN', en: 'through the VPN' }, value: 'vpn connect → jump host → rdp 10.20.1.15' }
    ]
  },
  knob: {
    label: { ar: 'محاولات في الساعة', en: 'attempts per hour' },
    min: 1, max: 5000, step: 1, value: 2400
  },
  metrics: [
    { key: 'tries', label: { ar: 'محاولات', en: 'attempts' } },
    { key: 'in', label: { ar: 'دخول', en: 'signed in' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var cmd = (p.payload || '').trim();
    var rate = p.knob == null ? 2400 : p.knob;
    var viaVpn = /vpn|jump/i.test(cmd);
    var weak = /summer2026/i.test(cmd);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: cmd });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'rdp  ' + rate.toLocaleString('en-US') + ' attempts/hour from 900 addresses (4625 event flood)' });
      if (weak && !viaVpn) {
        lines.push({ k: 'res', t: 'RDP  session established  ·  desktop of APP01  ·  Administrator' });
        lines.push({ k: 'log', t: '4624  logon type 10 (RemoteInteractive) user=Administrator src=198.51.100.77' });
        lines.push({ k: 'note', t: { ar: 'كلمة سر موسمية + بدون MFA + سطح مكتب مكشوف = تحكّم كامل. من هنا: تعطيل الحماية، إنشاء حساب، وتنفيذ أي شيء.', en: 'A seasonal password, no MFA and an exposed desktop equal full control: disable defences, create an account, run anything.' } });
        verdict = { ok: true, text: { ar: 'دخول ناجح بسطح المكتب: تحكّم كامل بالسيرفر.', en: 'A successful desktop sign-in: full control of the server.' } };
        state = [
          { k: 'exposed', v: '3389/tcp on the internet' },
          { k: 'nla', v: 'off' },
          { k: 'mfa', v: 'none' },
          { k: 'signed_in', v: 'Administrator (logon type 10)' },
          { k: 'next', v: 'disable Defender, create a local admin, move to other hosts' }
        ];
        metrics = { tries: rate.toLocaleString('en-US'), in: '✔', code: 'session' };
      } else {
        lines.push({ k: 'res', t: 'RDP  logon failed (401)' });
        lines.push({ k: 'note', t: { ar: 'المحاولة دي فشلت، بس المحاولات مستمرة: الهجوم تلقائي ومجاني، والنجاح مرة واحدة كفاية.', en: 'This attempt failed, but the attempts continue: the attack is automated and free, and one success is enough.' } });
        verdict = { ok: false, text: { ar: 'المحاولة فشلت — لسه في محاولات جاية.', en: 'The attempt failed, and more are coming.' } };
        state = [{ k: 'exposed', v: '3389/tcp on the internet' }, { k: 'attempts', v: rate.toLocaleString('en-US') + '/hour' }];
        metrics = { tries: rate.toLocaleString('en-US'), in: '—', code: '401' };
      }
    } else {
      lines.push({ k: 'log', t: 'fw   inbound tcp/3389 → DENY (no internet-facing RDP in this estate)' });
      if (viaVpn) {
        lines.push({ k: 'res', t: 'VPN  mfa=push+number-matching ok  →  jump host  →  rdp 10.20.1.15  (NLA enforced)' });
        lines.push({ k: 'log', t: '4624  logon type 10 from the jump host only  ·  admin account tier-1' });
        lines.push({ k: 'note', t: { ar: 'الدخول شغّال، لكن من مسار واحد محكوم: VPN بـMFA ثم محطة وسيطة. الهجوم التلقائي على 3389 مش لاقي حاجة.', en: 'Access still works, but only through one governed path: VPN with MFA, then a jump host. The automated attack on 3389 finds nothing.' } });
        verdict = { ok: false, text: { ar: 'الدخول بيتم من مسار محكوم فقط: VPN + MFA + محطة وسيطة.', en: 'Access happens only through the governed path: VPN, MFA, jump host.' } };
        state = [
          { k: 'edge', v: '3389 denied' },
          { k: 'vpn', v: 'MFA required (number matching)' },
          { k: 'jump_host', v: 'only source allowed to reach servers' },
          { k: 'nla', v: 'enforced' }
        ];
        metrics = { tries: '0', in: 'via jump host', code: 'ok' };
      } else {
        lines.push({ k: 'res', t: 'connect  timeout (packets dropped at the edge)' });
        verdict = { ok: false, text: { ar: '3389 مقفول من الإنترنت: المحاولة ما وصلتش أصلًا.', en: '3389 is closed from the internet: the attempt never arrived.' } };
        state = [{ k: 'edge', v: '3389 denied' }, { k: 'attempts_seen', v: '0' }];
        metrics = { tries: '0', in: '—', code: 'timeout' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

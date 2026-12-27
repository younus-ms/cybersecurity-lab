// المحطة 91 — مكتب المساعدة: الهندسة الاجتماعية بالصوت.
// الفكرة: أسهل طريقة لدخول حساب مش كسر كلمة السر، هو إنك تطلبها من اللي بيسلّمها.
// المحطة بتوريك سكربت الاتصال وإزاي التحقق المستقل بيوقفه.
SEC.define({
  num: 91, cat: 'human', icon: SEC.ICON.human,
  title: { ar: 'مكتب المساعدة: أسهل باب هو التليفون', en: 'The helpdesk: the easiest door is a phone call' },
  subtitle: { ar: 'ضغط ووقت وإجراء مكتوب', en: 'Pressure, timing and a written procedure' },
  card: {
    ar: 'اتصال من «مدير مالي» في يوم مزدحم: عايز إعادة تعيين كلمة سر بسرعة، وهو في اجتماع. الضغط والسلطة والتوقيت بيعملوا الشغل بدل أي أداة.',
    en: 'A call from a "finance director" on a busy day: a password reset, urgently, during a meeting. Pressure, authority and timing do the work instead of any tool.'
  },
  fact: {
    ar: 'العناصر الأربعة: <b>شخصية معروفة</b>، <b>حاجة عاجلة</b>، <b>خوف من العقاب أو خسارة</b>، و<b>إجراء غير واضح</b>. الحل مش تدريب الناس على الشك، لكن <b>إجراء تحقق مستقل</b>: اتصال بمكالمة على رقم مسجّل، وطلب موافقة، وتوثيق كل إعادة تعيين.',
    en: 'Four elements: <b>a known persona</b>, <b>urgency</b>, <b>fear of loss</b>, and <b>an unclear procedure</b>. The answer is not training people to be suspicious but an <b>independent verification step</b>: call back on a registered number, require approval, and log every reset.'
  },
  tryThis: {
    ar: 'جرّب المكالمة وشوف الحساب بيفتح إزاي. بعدها فعّل الدفاع: تحقق مستقل وموافقة وتوثيق.',
    en: 'Run the call and watch the account open. Then switch the defence on: independent verification, approval and logging.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الهجوم على الإجراء مش على الشخص. <b>تحقق مستقل + موافقة + توثيق</b> بيقفل الباب.</b>',
    en: '<b>Takeaway:</b> the attack targets the procedure, not the person. <b>Independent verification + approval + logging</b> closes the door.'
  },
  source: { label: 'MITRE ATT&CK T1566 — Phishing (social engineering precursor)', url: 'https://attack.mitre.org/techniques/T1566/' },
  mitre: 'T1566',
  target: {
    name: { ar: 'مكتب المساعدة — إعادة تعيين', en: 'The helpdesk — password reset' },
    url: 'itsm://helpdesk/reset',
    stack: { ar: 'إجراء شفهي بلا تحقق', en: 'a verbal procedure with no verification' },
    holds: { ar: 'حساب المدير المالي', en: 'the finance director account' }
  },
  control: {
    name: { ar: 'تحقق مستقل وموافقة موثّقة', en: 'Independent verification and recorded approval' },
    layer: { ar: 'طبقة البشر', en: 'the human layer' },
    how: {
      ar: 'إعادة التعيين بتتم بعد اتصال على الرقم المسجّل في النظام (مش الرقم اللي في المكالمة)، وبموافقة المدير، وبتتسجّل في تذكرة، والحسابات الحساسة ليها مسار إضافي (حضوري أو موافقة اثنين).',
      en: 'A reset happens after a call-back to the number on record (not the number given in the call), with manager approval, logged in a ticket, and sensitive accounts follow an extra path (in person or two-person approval).'
    }
  },
  payload: {
    label: { ar: 'حالة الإجراء', en: 'procedure state' },
    value: 'إعادة تعيين شفهية',
    presets: [
      { label: { ar: 'إعادة تعيين شفهية', en: 'verbal reset' }, value: 'إعادة تعيين شفهية' },
      { label: { ar: 'تحقق بالبريد', en: 'email verification' }, value: 'تحقق بالبريد' },
      { label: { ar: 'تحقق مستقل', en: 'independent verification' }, value: 'تحقق مستقل' }
    ]
  },
  metrics: [
    { key: 'time', label: { ar: 'زمن الاختراق', en: 'time to breach' } },
    { key: 'verify', label: { ar: 'تحقق', en: 'verification' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var verbal = /شفهية/.test(t), mail = /بالبريد/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'call  "this is the finance director, I am in a board meeting"  ·  procedure: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (verbal) {
        lines.push({ k: 'log', t: 'agent  asks the employee ID  ·  attacker reads one from a public profile' });
        lines.push({ k: 'res', t: 'temporary password issued over the phone  ·  MFA reset "because the phone was replaced"' });
        lines.push({ k: 'log', t: 'attacker signs in 4 minutes later  ·  no ticket, no callback, no record' });
        lines.push({ k: 'note', t: { ar: 'الإجراء الشفهي بيحوّل المكتب لأداة في يد المهاجم.', en: 'A verbal procedure turns the helpdesk into a tool in the attacker hand.' } });
        verdict = { ok: true, text: { ar: 'الحساب اتفتح في أربع دقايق بمكالمة.', en: 'The account opened in four minutes on one call.' } };
        state = [{ k: 'verification', v: 'none' }, { k: 'callback', v: 'none' }, { k: 'ticket', v: 'none' }, { k: 'mfa_reset', v: 'yes' }];
        metrics = { time: '4 min', verify: 'none', code: 'compromised' };
      } else if (mail) {
        lines.push({ k: 'log', t: 'agent  sends a confirmation email to the address on the call' });
        lines.push({ k: 'res', t: 'attacker controls that mailbox  ·  confirms  ·  reset proceeds' });
        verdict = { ok: true, text: { ar: 'التحقق بالبريد رجع لنفس المهاجم.', en: 'Email verification went back to the attacker.' } };
        state = [{ k: 'verification', v: 'email to an attacker address' }, { k: 'callback', v: 'none' }, { k: 'ticket', v: 'none' }];
        metrics = { time: '11 min', verify: 'circular', code: 'compromised' };
      } else {
        lines.push({ k: 'log', t: 'agent  calls back on the number in the directory  ·  the real director answers' });
        lines.push({ k: 'res', t: 'the request is not confirmed  ·  no reset  ·  security notified' });
        verdict = { ok: false, text: { ar: 'الاتصال على الرقم المسجّل كشف المحاولة.', en: 'The call-back to the registered number exposed the attempt.' } };
        state = [{ k: 'verification', v: 'call-back to record' }, { k: 'reset', v: 'refused' }, { k: 'notified', v: 'security team' }];
        metrics = { time: 'n/a', verify: 'independent', code: 'stopped' };
      }
    } else {
      lines.push({ k: 'log', t: 'procedure  every reset requires: call-back on record, manager approval, ticket, and a note of the reason' });
      lines.push({ k: 'log', t: 'sensitive accounts  two-person approval  ·  MFA reset requires in-person or video with ID' });
      lines.push({ k: 'res   the call ended without a reset  ·  ticket opened with the caller number for the security team' });
      lines.push({ k: 'siem   spike in reset requests from one number → alert  ·  MFA reset attempts always alerted' });
      lines.push({ k: 'note', t: { ar: 'الموظف ما اتحمّلش مسؤولية الشك: الإجراء نفسه هو اللي حمى الحساب.', en: 'The employee did not have to be suspicious: the procedure protected the account.' } });
      verdict = { ok: false, text: { ar: 'الإجراء منع المحاولة قبل ما توصل لصاحب القرار.', en: 'The procedure stopped the attempt before it reached a decision maker.' } };
      state = [
        { k: 'verification', v: 'call-back to record' },
        { k: 'approval', v: 'manager, two-person for sensitive' },
        { k: 'logging', v: 'ticket + caller number' },
        { k: 'result', v: 'refused, reported' }
      ];
      metrics = { time: 'n/a', verify: 'independent', code: 'blocked' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

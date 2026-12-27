// المحطة 48 — نفس التجاوز، مع حمايات المُصرِّف: الحماية بتحوّل النجاح لفشل.
// الفكرة: canary وNX وASLR مش بتمنع الثغرة، بتمنع استغلالها.
// الدفاع: تفعيل الحمايات الثلاث + PIE + فحص تلقائي في البناء.
SEC.define({
  num: 48, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'حمايات الذاكرة: canary وNX وASLR', en: 'Memory mitigations: canary, NX and ASLR' },
  subtitle: { ar: 'نفس الثغرة، نتيجة مختلفة', en: 'the same bug, a different outcome' },
  card: {
    ar: 'نفس الكتابة الزيادة، لكن الملف مبني بحمايات: قيمة canary قبل عنوان الرجوع، وستاك غير قابل للتنفيذ، وعناوين عشوائية. الكتابة بتكتشف قبل ما تنفع.',
    en: 'The same oversized write, but the binary is built with mitigations: a canary before the return address, a non-executable stack, and randomised addresses. The write is detected before it helps.'
  },
  fact: {
    ar: 'ثلاث طبقات: <b>Stack canary</b> قيمة عشوائية بين المخزن وعنوان الرجوع، بتتفحص قبل الرجوع، فالتجاوز بيتكشف. <b>NX</b> بيمنع تنفيذ الكود من الستاك. <b>ASLR/PIE</b> بيعشوش العنوان اللي المهاجم عايز يقفز له. مع بعض، استغلال الثغرة بيحتاج تسريب عنوان + تجاوز canary — وده بيرفع التكلفة بشكل حاسم.',
    en: 'Three layers: a <b>stack canary</b> sits between the buffer and the return address and is checked before returning, so the overflow is detected. <b>NX</b> stops executing code from the stack. <b>ASLR/PIE</b> randomises the address the attacker wants to jump to. Together they force an address leak plus a canary bypass, which raises the cost decisively.'
  },
  tryThis: {
    ar: 'شغّل نفس الحمولة على الملف المحمي وشوف النتيجة. بعدها فعّل الدفاع: الحمايات الثلاث مفعّلة، والبرنامج بيرفض الخروج بأمان.',
    en: 'Run the same payload against the hardened binary and watch the result. Then switch the defence on: all three mitigations are enabled and the program exits safely.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الحمايات بترفع تكلفة الاستغلال مش بتمنع الثغرة. <b>canary + NX + ASLR/PIE</b> في كل بناء، مع فحص آلي (<code>checksec</code>) بيمنع نسيانها.',
    en: '<b>Takeaway:</b> mitigations raise the cost of exploitation; they do not remove the bug. <b>Canary, NX and ASLR/PIE</b> in every build, with an automated <code>checksec</code> gate so they are never forgotten.'
  },
  source: { label: 'CWE-121 — Stack-based Buffer Overflow (mitigations)', url: 'https://cwe.mitre.org/data/definitions/121.html' },
  mitre: 'T1203',
  target: {
    name: { ar: 'نفس الخدمة — نسخة مبنية بحمايات', en: 'The same service — hardened build' },
    url: 'tcp://app01:9000/greet',
    stack: { ar: 'gcc -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -pie', en: 'gcc -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -pie' },
    holds: { ar: 'نفس العملية، لكن الذاكرة محمية', en: 'the same process, with protected memory' }
  },
  control: {
    name: { ar: 'canary + NX + ASLR/PIE', en: 'Canary + NX + ASLR/PIE' },
    layer: { ar: 'طبقة البناء', en: 'the build layer' },
    how: {
      ar: 'الحمايات بتتفعّل وقت الترجمة (<code>-fstack-protector-strong</code>، <code>-z noexecstack</code>، <code>-pie -fPIE</code>)، وASLR مفعّل على مستوى النظام، وبوابة CI بتشغّل <code>checksec</code> وترفض أي بناء بدونها.',
      en: 'Mitigations are enabled at compile time (<code>-fstack-protector-strong</code>, <code>-z noexecstack</code>, <code>-pie -fPIE</code>), ASLR is on at system level, and a CI gate runs <code>checksec</code> and refuses any build that lacks them.'
    }
  },
  knob: {
    label: { ar: 'طول الاسم (بايت)', en: 'name length (bytes)' },
    min: 8, max: 200, step: 4, value: 88
  },
  metrics: [
    { key: 'canary', label: { ar: 'canary', en: 'canary' } },
    { key: 'exec', label: { ar: 'تنفيذ', en: 'execution' } },
    { key: 'state', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var len = p.knob == null ? 88 : p.knob;
    var over = Math.max(0, len - 63);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /greet  name=(' + len + ' bytes)  →  hardened binary' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'checksec  NX disabled  ·  Stack Canary: no  ·  PIE: no  ·  RELRO: partial' });
      if (over > 0) {
        lines.push({ k: 'res', t: 'segfault at 0x4141414141414141  ·  return address controlled' });
        lines.push({ k: 'log', t: 'gdb    EIP=0x41414141  ·  stack executable → shellcode at buf runs' });
        verdict = { ok: true, text: { ar: 'الحمايات مطفأة: نفس الاستغلال نجح.', en: 'Mitigations off: the same exploit worked.' } };
        state = [{ k: 'nx', v: 'disabled' }, { k: 'canary', v: 'absent' }, { k: 'pie', v: 'no' }, { k: 'result', v: 'control of EIP' }];
        metrics = { canary: '✘', exec: '✔', state: 'exploited' };
      } else {
        lines.push({ k: 'res', t: 'Hello …  (no overflow)' });
        verdict = { ok: false, text: { ar: 'مفيش تجاوز في الطول ده.', en: 'No overflow at this length.' } };
        state = [{ k: 'canary', v: 'absent' }];
        metrics = { canary: '✘', exec: '—', state: 'ok' };
      }
    } else {
      lines.push({ k: 'log', t: 'checksec  NX enabled  ·  Stack Canary: yes  ·  PIE: yes  ·  RELRO: full' });
      if (over > 0) {
        lines.push({ k: 'res', t: '*** stack smashing detected ***: terminated  (SIGABRT)' });
        lines.push({ k: 'log', t: 'libc   __stack_chk_fail at return: canary 0x3f9a… expected, found 0x41414141' });
        lines.push({ k: 'log', t: 'kernel ASLR: base randomised per run; the address the attacker needs is unknown' });
        lines.push({ k: 'note', t: { ar: 'التجاوز حصل، لكن canary كشفه قبل الرجوع، والعملية اتقتلت بأمان. حتى لو عدّى، NX مش هينفّذ والـASLR بيخفي العنوان.', en: 'The overflow happened, but the canary detected it before returning and the process died safely. Even past that, NX would not execute and ASLR hides the address.' } });
        verdict = { ok: false, text: { ar: 'الثغرة موجودة، والاستغلال فشل: العملية اتقتلت.', en: 'The bug is still there, but exploitation failed: the process was killed.' } };
        state = [
          { k: 'nx', v: 'enabled (stack not executable)' },
          { k: 'canary', v: 'detected at return → abort' },
          { k: 'pie_aslr', v: 'addresses randomised' },
          { k: 'result', v: 'no code execution' }
        ];
        metrics = { canary: '✔', exec: '—', state: 'aborted' };
      } else {
        lines.push({ k: 'res', t: 'Hello …' });
        verdict = { ok: false, text: { ar: 'اسم في الحدود: مفيش تجاوز أصلًا.', en: 'A name within bounds: no overflow at all.' } };
        state = [{ k: 'canary', v: 'present' }];
        metrics = { canary: '✔', exec: '—', state: 'ok' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

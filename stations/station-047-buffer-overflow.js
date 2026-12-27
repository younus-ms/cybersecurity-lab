// المحطة 47 — تجاوز سعة المخزن: الكتابة بعد نهاية المصفوفة.
// الفكرة: دالة بتنسخ نصًا أطول من المساحة المحجوزة، فالكتابة بتعدّي على عنوان الرجوع.
// الدفاع: حدود واضحة على النسخ (strncpy/snprintf)، ولغات آمنة، وفحص الحدود في المراجعة.
SEC.define({
  num: 47, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'تجاوز سعة المخزن: 24 بايت زيادة تقلب عنوان الرجوع', en: 'Buffer overflow: 24 extra bytes overwrite the return address' },
  subtitle: { ar: 'strcpy على مدخل المستخدم', en: 'strcpy on user input' },
  card: {
    ar: 'دالة بتاخد نصًا من الشبكة وتنسخه في مخزن 64 بايت بدون فحص طول. لو النص 88 بايت، آخر 24 بيتكتبوا فوق عنوان الرجوع.',
    en: 'A function takes a name from the network and copies it into a 64-byte buffer with no length check. An 88-byte name writes its last 24 bytes over the return address.'
  },
  fact: {
    ar: 'المخزن المحلي على الستاك جنبه عنوان الرجوع (return address). <code>strcpy(buf, input)</code> بينسخ لحد ما يلاقي نهاية النص، فلو النص أطول، الكتابة بتكمل فوق العنوان. لما الدالة ترجع، المعالج بيقفز للعنوان اللي كتبه المهاجم. الحل: <code>snprintf</code> بحد أقصى، أو لغة بتتحقق من الحدود.',
    en: 'A local buffer on the stack sits next to the return address. <code>strcpy(buf, input)</code> copies until it finds a terminator, so a longer input keeps writing over that address. When the function returns, the CPU jumps where the attacker wrote. The fix: <code>snprintf</code> with a bound, or a language that checks bounds.'
  },
  tryThis: {
    ar: 'زوّد طول الاسم وشوف الكتابة بتعدّي على عنوان الرجوع. بعدها فعّل الدفاع: النسخ بقى بحد أقصى 63 بايت، والزيادة بتترفض.',
    en: 'Grow the name and watch the write cross the return address. Then switch the defence on: the copy is bounded at 63 bytes and the excess is refused.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الكتابة بلا حد هي أصل معظم ثغرات الذاكرة. <b>دالة نسخ بحد</b> + <b>فحص طول قبل النسخ</b> + <b>لغة آمنة</b> حيث ينفع. والمراجعة بترصد <code>strcpy</code> و<code>sprintf</code> و<code>gets</code> فورًا.',
    en: '<b>Takeaway:</b> unbounded writes are the root of most memory bugs. A <b>bounded copy</b>, a <b>length check before copying</b>, and a <b>safe language</b> where possible. Review spots <code>strcpy</code>, <code>sprintf</code> and <code>gets</code> immediately.'
  },
  source: { label: 'CWE-121 — Stack-based Buffer Overflow', url: 'https://cwe.mitre.org/data/definitions/121.html' },
  mitre: 'T1203',
  target: {
    name: { ar: 'خدمة شبكة مكتوبة بـC', en: 'A network service written in C' },
    url: 'tcp://app01:9000/greet',
    stack: { ar: 'C، مخزن 64 بايت على الستاك، strcpy بدون فحص', en: 'C, a 64-byte stack buffer, strcpy with no check' },
    holds: { ar: 'العملية نفسها — وصلاحية الخدمة على السيرفر', en: 'the process itself, and the service privileges on the host' }
  },
  control: {
    name: { ar: 'نسخ بحد أقصى + فحص طول', en: 'Bounded copy + length check' },
    layer: { ar: 'طبقة الكود', en: 'the code layer' },
    how: {
      ar: '<code>snprintf(buf, sizeof(buf), "%s", input)</code> بينسخ 63 بايت كحد أقصى ويضمن النهاية. وفوق كده فحص طول قبل النسخ: أي مدخل أطول من 63 بيرجع 400.',
      en: '<code>snprintf(buf, sizeof(buf), "%s", input)</code> copies at most 63 bytes and always terminates. On top of that a length check refuses any input longer than 63 with a 400.'
    }
  },
  knob: {
    label: { ar: 'طول الاسم (بايت)', en: 'name length (bytes)' },
    min: 8, max: 200, step: 4, value: 88
  },
  metrics: [
    { key: 'over', label: { ar: 'بايت زيادة', en: 'bytes past the end' } },
    { key: 'ret', label: { ar: 'عنوان الرجوع', en: 'return address' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var len = p.knob == null ? 88 : p.knob;
    var over = Math.max(0, len - 63);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'POST /greet  name="' + 'A'.repeat(Math.min(len, 24)) + (len > 24 ? '…' : '') + '"  (' + len + ' bytes)' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'c  char buf[64]; strcpy(buf, name);   // no length check' });
      if (over > 0) {
        lines.push({ k: 'log', t: 'stack  buf[0..63] ← name[0..63]   then ' + over + ' bytes past the end' });
        lines.push({ k: 'res', t: 'memory  0x7ffd4a10: 41 41 41 41 … (64) | saved RBP 41 41 41 41 | return addr ' + (over >= 8 ? '41 41 41 41 41 41 41 41' : '41 41 41 41') });
        lines.push({ k: 'log', t: 'crash   SIGSEGV at 0x4141414141414141 (return address overwritten)' });
        lines.push({ k: 'note', t: { ar: 'الكتابة عدّت حدود المخزن ووصلت لعنوان الرجوع. القيمة 0x41414141 هي حرف A — يعني المهاجم هو اللي كتب العنوان.', en: 'The write crossed the buffer and reached the return address. The value 0x41414141 is the letter A, which means the attacker wrote the address.' } });
        verdict = { ok: true, text: { ar: 'عنوان الرجوع اتكتب: مسار لتنفيذ كود بصلاحية الخدمة.', en: 'The return address was overwritten: a path to code execution as the service.' } };
        state = [
          { k: 'buffer', v: 'buf[64] on the stack' },
          { k: 'input', v: len + ' bytes' },
          { k: 'overflow', v: over + ' bytes past the end' },
          { k: 'saved_return', v: '0x4141414141414141 (attacker-controlled)' },
          { k: 'impact', v: 'code execution as the service account' }
        ];
        metrics = { over: String(over), ret: 'overwritten', code: 'crash' };
      } else {
        lines.push({ k: 'res', t: 'Hello ' + 'A'.repeat(Math.min(len, 24)) + '…' });
        verdict = { ok: false, text: { ar: 'الاسم جوه الحدود: مفيش تجاوز.', en: 'The name fits: no overflow.' } };
        state = [{ k: 'input', v: len + ' bytes' }, { k: 'buffer', v: '64 bytes, fits' }];
        metrics = { over: '0', ret: 'intact', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'c  if (strlen(name) > 63) return 400;  snprintf(buf, sizeof(buf), "%s", name);' });
      if (over > 0) {
        lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"name_too_long","max":63}' });
        lines.push({ k: 'log', t: 'app  rejected before any copy  ·  no stack write attempted' });
        lines.push({ k: 'note', t: { ar: 'الفحص رفض قبل النسخ، والنسخ نفسه بحد أقصى. مفيش بايت واحد كتب بره المخزن.', en: 'The check refused before any copy, and the copy itself is bounded. Not one byte was written outside the buffer.' } });
        verdict = { ok: false, text: { ar: 'مفيش تجاوز: الفحص قبل النسخ والدالة بحد.', en: 'No overflow: the check runs first and the copy is bounded.' } };
        state = [
          { k: 'input', v: len + ' bytes' },
          { k: 'check', v: 'len > 63 → 400' },
          { k: 'copy', v: 'snprintf(buf, 64, …) — bounded' },
          { k: 'stack', v: 'untouched' }
        ];
        metrics = { over: '0', ret: 'intact', code: '400' };
      } else {
        lines.push({ k: 'res', t: 'Hello ' + 'A'.repeat(Math.min(len, 24)) + '…' });
        verdict = { ok: false, text: { ar: 'اسم في الحدود: نفس النتيجة للمستخدم.', en: 'A name within bounds: the same result for the user.' } };
        state = [{ k: 'copy', v: 'snprintf, bounded' }];
        metrics = { over: '0', ret: 'intact', code: '200' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

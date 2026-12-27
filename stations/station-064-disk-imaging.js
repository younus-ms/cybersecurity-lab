// المحطة 64 — صورة القرص والتحقق من السلامة.
// الفكرة: التحقيق بيتم على نسخة، لا على الأصل. والنسخة لازم تتحقق بهاش،
// وإلا الدليل مش مقبول — ولو حاسب الهاش على الأصل بدل النسخة، التحقق بيفشل.
SEC.define({
  num: 64, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'صورة القرص: الهاش هو الدليل', en: 'Disk imaging: the hash is the evidence' },
  subtitle: { ar: 'نسخة مطابقة، أصل سليم', en: 'An identical copy, an untouched original' },
  card: {
    ar: 'التحقيق بيشتغل على صورة، لا على القرص الأصلي. لو حاسب الهاش على القرص الحي، النتيجة بتختلف عن الصورة، والدليل بيبقى محل شك.',
    en: 'Forensics works on an image, not the original disk. Hash the live disk and the value differs from the image, and the evidence becomes contestable.'
  },
  fact: {
    ar: 'ثلاث قواعد: <b>مانع الكتابة</b> (write blocker) على الأصل، <b>صورة كاملة</b> (bit-for-bit) لا نسخ ملفات، و<b>هاش قبل وبعد</b> يتطابق. هاش الأصل الحي ممكن يختلف عن الصورة لأن النظام بيكتب على القرص في نفس اللحظة — وده مش تلاعب، لكنه بيلغي حجّة التطابق.',
    en: 'Three rules: a <b>write blocker</b> on the original, a <b>full bit-for-bit image</b> rather than a file copy, and a <b>hash before and after</b> that matches. A hash of the live disk can differ from the image because the system writes during imaging, which is not tampering but does destroy the matching argument.'
  },
  tryThis: {
    ar: 'جرّب الطرق الثلاثة وشوف الهاش بيتطابق ولا لأ. بعدها فعّل الدفاع: مانع كتابة، صورة كاملة، وهاش متطابق موثّق.',
    en: 'Try all three methods and see whether the hash matches. Then switch the defence on: write blocker, full image, matching hash recorded.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الدليل بيساوي الصورة + الهاش المتطابق + سلسلة الحفظ. <b>مانع كتابة وصورة كاملة</b> هما الأساس.',
    en: '<b>Takeaway:</b> evidence equals the image plus a matching hash plus custody. <b>A write blocker and a full image</b> are the foundation.'
  },
  source: { label: 'NIST SP 800-86 — Forensic techniques in incident response', url: 'https://csrc.nist.gov/pubs/sp/800/86/final' },
  mitre: 'T1070',
  target: {
    name: { ar: 'قرص الجهاز المصاب', en: 'The infected host disk' },
    url: 'ir://host-ws14/disk0',
    stack: { ar: 'قرص 512 GB، الجهاز حي', en: 'a 512 GB disk, host running' },
    holds: { ar: 'الملفات المحذوفة وسجل الأحداث', en: 'deleted files and the event log' }
  },
  control: {
    name: { ar: 'مانع كتابة وصورة كاملة وهاش متطابق', en: 'Write blocker, full image, matching hash' },
    layer: { ar: 'طبقة التحقيق', en: 'the forensics layer' },
    how: {
      ar: 'الجهاز بيتفصل أو بيتحط في وضع قراءة فقط، والصورة بتتأخذ bit-for-bit بأداة موثّقة، والهاش بيتحسب على الأصل وعلى الصورة والاتنين لازم يتطابقوا ويتسجّلوا في نموذج الحفظ.',
      en: 'The host is taken offline or set read-only, a bit-for-bit image is taken with a documented tool, and a hash is computed on the source and the image; both must match and be recorded on the custody form.'
    }
  },
  payload: {
    label: { ar: 'طريقة التصوير', en: 'imaging method' },
    value: 'نسخ ملفات من قرص حي',
    presets: [
      { label: { ar: 'نسخ ملفات من قرص حي', en: 'file copy from a live disk' }, value: 'نسخ ملفات من قرص حي' },
      { label: { ar: 'صورة كاملة من قرص حي', en: 'full image, live disk' }, value: 'صورة كاملة من قرص حي' },
      { label: { ar: 'صورة كاملة بمانع كتابة', en: 'full image via write blocker' }, value: 'صورة كاملة بمانع كتابة' }
    ]
  },
  metrics: [
    { key: 'hash', label: { ar: 'الهاش', en: 'hash' } },
    { key: 'complete', label: { ar: 'اكتمال', en: 'complete' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var copy = /نسخ ملفات/.test(t), live = /قرص حي/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'image  disk0 (512 GB)  ·  method: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (copy) {
        lines.push({ k: 'log', t: 'copy  user files only  ·  deleted files skipped  ·  timestamps not preserved' });
        lines.push({ k: 'res', t: 'source hash != image hash  ·  no bit-for-bit match  ·  deleted artefacts absent' });
        lines.push({ k: 'note', t: { ar: 'نسخة الملفات مش صورة: الملفات المحذوفة (وأغلب الأدلة) مش موجودة، والتواريخ اتغيّرت.', en: 'A file copy is not an image: deleted files, where most evidence lives, are absent and timestamps changed.' } });
        verdict = { ok: true, text: { ar: 'نسخة ملفات لا تصلح كدليل جنائي.', en: 'A file copy is not forensic evidence.' } };
        state = [{ k: 'image_type', v: 'file copy' }, { k: 'deleted_files', v: 'absent' }, { k: 'hash_match', v: 'no' }];
        metrics = { hash: 'mismatch', complete: 'no', code: 'unusable' };
      } else {
        lines.push({ k: 'log', t: 'dd  bit-for-bit image of a live disk  ·  OS writing during imaging' });
        lines.push({ k: 'res', t: 'image 512 GB  ·  source hash != image hash (source changed mid-imaging)' });
        lines.push({ k: 'note', t: { ar: 'الصورة كاملة، لكن الأصل اتغيّر أثناء التصوير. الهاش مختلف، ومحامي الخصم هيسأل ليه.', en: 'The image is complete, but the source changed during imaging. The hash differs, and opposing counsel will ask why.' } });
        verdict = { ok: true, text: { ar: 'صورة كاملة بهاش غير متطابق: الدليل قابل للطعن.', en: 'A full image with a mismatched hash: contestable evidence.' } };
        state = [{ k: 'image_type', v: 'full (live)' }, { k: 'deleted_files', v: 'present' }, { k: 'hash_match', v: 'no' }];
        metrics = { hash: 'mismatch', complete: 'yes', code: 'contestable' };
      }
    } else {
      lines.push({ k: 'log', t: 'write blocker  attached  ·  device exposed read-only' });
      lines.push({ k: 'log', t: 'image  bit-for-bit  ·  512 GB  ·  tool and version recorded' });
      lines.push({ k: 'res', t: 'sha256 source = 3f9c…a1  ·  sha256 image = 3f9c…a1  ·  MATCH' });
      lines.push({ k: 'log', t: 'verify  image re-hashed after transfer  ·  match again  ·  both values on the custody form' });
      lines.push({ k: 'siem   no write occurred on the source (blocker log attached)' });
      verdict = { ok: false, text: { ar: 'صورة مطابقة، أصل سليم، وهاشان متطابقان موثّقان.', en: 'A matching image, an untouched original, and two matching hashes on record.' } };
      state = [
        { k: 'write_blocker', v: 'yes' },
        { k: 'image_type', v: 'bit-for-bit, 512 GB' },
        { k: 'hash', v: 'sha256 match (source = image)' },
        { k: 'custody', v: 'values recorded' }
      ];
      metrics = { hash: 'match', complete: 'yes', code: 'admissible' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

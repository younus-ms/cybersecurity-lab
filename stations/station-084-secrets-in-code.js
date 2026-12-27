// المحطة 84 — أسرار في الكود: المفتاح اللي في المستودع.
// الفكرة: مفتاح مكتوب في الكود أو في ملف .env مرفوع بالغلط بيبقى متاح للجميع.
// المحطة بتوريك إزاي بيحصل، وإزاي الكشف الآلي قبل الدفع بيمنعه.
SEC.define({
  num: 84, cat: 'cloud', icon: SEC.ICON.cloud,
  title: { ar: 'أسرار في الكود: المفتاح اللي في المستودع', en: 'Secrets in code: the key that lives in the repo' },
  subtitle: { ar: 'ملف .env اتضاف بالغلط', en: 'A .env file committed by mistake' },
  card: {
    ar: 'مفتاح API في الكود بيتدفع للمستودع، ويفضل في التاريخ حتى لو اتمسح. وأدوات فحص المستودعات العامة بتلاقيه في دقايق — والمهاجم كمان.',
    en: 'An API key in code gets pushed to the repo and stays in history even after deletion. Scanners watching public repos find it in minutes, and so do attackers.'
  },
  fact: {
    ar: 'السر بيتسرّب بثلاث طرق: <b>مكتوب في الكود</b>، <b>ملف إعداد مرفوع</b>، أو <b>في سجل البناء</b> (طباعة متغير بيئة). والعلاج ثلاثي: <b>كشف آلي قبل الدفع</b> (pre-commit hook)، <b>خزنة أسرار</b> بدل الملفات، و<b>إبطال فوري وإعادة توليد</b> لو حصل تسريب — لأن المسح من التاريخ مش كفاية.',
    en: 'A secret leaks three ways: <b>hard-coded</b>, <b>a committed config file</b>, or <b>in build logs</b> (printing an environment variable). The fix has three parts: <b>automatic pre-commit detection</b>, a <b>secrets vault</b> instead of files, and <b>immediate revocation and regeneration</b> after a leak, because deleting from history is not enough.'
  },
  tryThis: {
    ar: 'جرّب الدفع المباشر وشوف المفتاح بيتكشف. بعدها فعّل الدفاع: خطاف قبل الدفع وخزنة أسرار.',
    en: 'Push directly and watch the key get discovered. Then switch the defence on: a pre-commit hook and a secrets vault.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> المسح من التاريخ مش إبطال. <b>كشف قبل الدفع + خزنة + إبطال فوري</b> هو اللي بيحمي.',
    en: '<b>Takeaway:</b> deleting from history is not revocation. <b>Pre-commit detection + a vault + immediate revocation</b> is what protects you.'
  },
  source: { label: 'OWASP Secrets Management Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html' },
  mitre: 'T1552.001',
  target: {
    name: { ar: 'مستودع الكود', en: 'The code repository' },
    url: 'git://repo/payments-api',
    stack: { ar: 'دفع مباشر للفرع الرئيسي', en: 'direct push to the main branch' },
    holds: { ar: 'مفتاح الدفع ومفتاح قاعدة البيانات', en: 'the payment key and the database key' }
  },
  control: {
    name: { ar: 'كشف قبل الدفع وخزنة أسرار', en: 'Pre-commit detection and a secrets vault' },
    layer: { ar: 'طبقة السحابة', en: 'the cloud layer' },
    how: {
      ar: 'خطاف قبل الدفع بيفحص الأنماط المعروفة، والدفع المباشر للفرع الرئيسي ممنوع، والكود بيقرا الأسرار من خزنة وقت التشغيل، وأي مفتاح مكشوف بيتبطل ويُعاد توليده في دقايق.',
      en: 'A pre-commit hook scans for known patterns, direct pushes to main are blocked, code reads secrets from a vault at runtime, and any exposed key is revoked and regenerated within minutes.'
    }
  },
  payload: {
    label: { ar: 'طريقة التسرّب', en: 'leak path' },
    value: 'مفتاح في الكود',
    presets: [
      { label: { ar: 'مفتاح في الكود', en: 'key in code' }, value: 'مفتاح في الكود' },
      { label: { ar: 'ملف .env مرفوع', en: '.env committed' }, value: 'ملف .env مرفوع' },
      { label: { ar: 'خزنة أسرار', en: 'secrets vault' }, value: 'خزنة أسرار' }
    ]
  },
  metrics: [
    { key: 'found', label: { ar: 'اكتُشف في', en: 'found in' } },
    { key: 'revoked', label: { ar: 'أُبطل', en: 'revoked' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var code = /في الكود/.test(t), env = /\.env/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'push  payments-api  ·  leak path: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (code) {
        lines.push({ k: 'log', t: 'commit 8f2a1c  ·  src/payments.js contains STRIPE_KEY = "sk_live_51H…"' });
        lines.push({ k: 'res', t: 'repo scanner flagged it 11 minutes after the push  ·  key still valid' });
        lines.push({ k: 'log', t: 'key used from 2 foreign IPs before revocation  ·  history still contains it in 3 commits' });
        verdict = { ok: true, text: { ar: 'المفتاح في التاريخ، واتستخدم قبل الإبطال.', en: 'The key is in history and was used before revocation.' } };
        state = [{ k: 'found_in', v: '11 minutes' }, { k: 'key_valid', v: 'yes, for 6 hours' }, { k: 'history', v: '3 commits' }];
        metrics = { found: '11 min', revoked: '6 hours late', code: 'used' };
      } else if (env) {
        lines.push({ k: 'log', t: 'commit 4c9de0  ·  .env with DB_PASSWORD and JWT_SECRET pushed to a public repo' });
        lines.push({ k: 'res', t: 'the file was deleted in the next commit  ·  it remains in history and in forks' });
        lines.push({ k: 'note', t: { ar: 'حذف الملف مش إبطال السر. التاريخ والنسخ المنسوخة لسه فيها.', en: 'Deleting the file does not revoke the secret. History and forks still hold it.' } });
        verdict = { ok: true, text: { ar: 'حذف الملف، والسر لسه حي في التاريخ.', en: 'The file is deleted and the secret is still live in history.' } };
        state = [{ k: 'file', v: 'deleted' }, { k: 'history', v: 'still present' }, { k: 'forks', v: 'unknown' }];
        metrics = { found: 'on push', revoked: 'never', code: 'leaked' };
      } else {
        lines.push({ k: 'log', t: 'runtime fetch from the vault  ·  short-lived token, 15 minutes' });
        lines.push({ k: 'res', t: 'no secret in the repo  ·  scanner clean  ·  token expires on its own' });
        verdict = { ok: false, text: { ar: 'مفيش سر في المستودع، والتوكن قصير العمر.', en: 'No secret in the repo, and the token is short-lived.' } };
        state = [{ k: 'repo', v: 'clean' }, { k: 'token_ttl', v: '15 min' }, { k: 'rotation', v: 'automatic' }];
        metrics = { found: 'nothing', revoked: 'n/a', code: 'clean' };
      }
    } else {
      lines.push({ k: 'log', t: 'pre-commit hook  pattern match on sk_live_, AWS keys, private key blocks  ·  commit blocked' });
      lines.push({ k: 'log', t: 'branch protection  direct push to main rejected  ·  review required' });
      lines.push({ k: 'log', t: 'runtime  secrets injected from the vault as short-lived tokens, never written to disk' });
      lines.push({ k: 'res   scanning of the whole history: 0 live secrets, 2 old ones already revoked' });
      lines.push({ k: 'siem   any push containing a secret-shaped string → alert to the platform team' });
      verdict = { ok: false, text: { ar: 'الدفع اتمنع قبل ما يحصل، والمفاتيح بتتولد لحظيًا.', en: 'The push was blocked before it happened, and keys are generated on demand.' } };
      state = [
        { k: 'pre_commit', v: 'blocking' },
        { k: 'branch_protection', v: 'on' },
        { k: 'secrets_source', v: 'vault, 15-min tokens' },
        { k: 'history_scan', v: '0 live secrets' }
      ];
      metrics = { found: 'pre-push', revoked: 'n/a', code: 'blocked' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

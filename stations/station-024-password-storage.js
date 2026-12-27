// المحطة 24 — تخزين كلمات السر: تكلفة الكسر بعد التسريب.
// الفكرة: لو الجدول اتسرّب، نوع الهاش هو اللي بيحدد تكلفة الكسر — مش طول الكلمة وحدها.
// الدفاع: Argon2id بإعدادات OWASP (19 MiB، تكرار 2، توازي 1) أو bcrypt بعامل ≥10.
SEC.define({
  num: 24, cat: 'identity', icon: SEC.ICON.identity,
  title: { ar: 'تخزين كلمات السر: MD5 بتكسر في 36 دقيقة', en: 'Password storage: MD5 falls in 36 minutes' },
  subtitle: { ar: 'الهاش هو التكلفة', en: 'the hash is the cost' },
  card: {
    ar: 'نفس كلمة السر، أربع طرق تخزين. الفرق بين MD5 وArgon2id مش «شكل» — هو فرق بين 36 دقيقة و109 سنة على نفس الجهاز.',
    en: 'One password, four storage choices. The gap between MD5 and Argon2id is not cosmetic: it is 36 minutes against 109 years on the same machine.'
  },
  fact: {
    ar: 'الهاش السريع (MD5/SHA‑256) متصمّم للسرعة، فالكراكينج بيستغل ده: مليارات التخمينات في الثانية. الهاش البطيء المتعمّد (bcrypt، Argon2id) بيستهلك وقتًا وذاكرة لكل تخمين، فالتكلفة بتتحوّل من الثانية للعقود. OWASP بتوصي بـArgon2id بـ19 MiB وتكرار 2 وتوازي 1 كحد أدنى، أو bcrypt بعامل 10 على الأقل بحد 72 بايت.',
    en: 'Fast hashes (MD5, SHA-256) are designed for speed, and cracking exploits exactly that: billions of guesses per second. Deliberately slow hashes (bcrypt, Argon2id) spend time and memory per guess, which turns the cost from seconds into decades. OWASP recommends Argon2id at 19 MiB, two iterations and one degree of parallelism as a minimum, or bcrypt with a work factor of at least 10 and a 72-byte limit.'
  },
  tryThis: {
    ar: 'بدّل بين الأنواع الأربعة وشوف الزمن بيتغيّر. بعدها فعّل الدفاع: النوع الثابت بقى Argon2id بالإعدادات الموصى بها، والهاش القديم بيُعاد حسابه عند أول دخول.',
    en: 'Switch between the four formats and watch the time move. Then switch the defence on: the stored format becomes Argon2id at the recommended settings, and old hashes are re-hashed on next sign-in.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> اختيار الهاش قرار أمني دائم — تغييره بعد التسريب مابيرجّعش اللي اتكسر. <b>Argon2id</b> أو <b>bcrypt</b> من اليوم الأول، وإعادة حساب الهاشات القديمة تدريجيًا.',
    en: '<b>Takeaway:</b> the hash choice is a permanent security decision; changing it after a breach does not undo what broke. Start with <b>Argon2id</b> or <b>bcrypt</b>, and re-hash old entries gradually.'
  },
  source: { label: 'OWASP Cheat Sheet — Password Storage', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html' },
  mitre: 'T1110.002',
  target: {
    name: { ar: 'نسخة مسرّبة من جدول المستخدمين', en: 'a leaked users table' },
    url: 'dump://portal/users.sql',
    stack: { ar: 'SQL dump فيه 240,000 صف بكلمات سر مُهشّرة', en: 'an SQL dump of 240,000 rows with hashed passwords' },
    holds: { ar: 'إيميلات وبصمات كلمات السر — والكلمات نفسها بتتقري من البصمة', en: 'emails and password hashes, and the passwords are recoverable from them' }
  },
  control: {
    name: { ar: 'Argon2id بإعدادات OWASP', en: 'Argon2id at the OWASP settings' },
    layer: { ar: 'طبقة التخزين', en: 'the storage layer' },
    how: {
      ar: 'Argon2id بـ<code>m=19456 KiB, t=2, p=1</code> مع ملح عشوائي لكل كلمة. التكلفة لكل تخمين بقت ثانية/جزء من الثانية وذاكرة 19 ميجا، فالتوازي على كارت شاشة بيبقى محدودًا بالذاكرة مش بالمعالج.',
      en: 'Argon2id at <code>m=19456 KiB, t=2, p=1</code> with a random salt per password. Each guess now costs time plus 19 MB of memory, so GPU parallelism is bounded by memory rather than compute.'
    }
  },
  choice: {
    label: { ar: 'طريقة التخزين', en: 'storage format' },
    options: [
      { label: { ar: 'MD5', en: 'MD5' }, value: 'md5' },
      { label: { ar: 'SHA‑256', en: 'SHA-256' }, value: 'sha256' },
      { label: { ar: 'bcrypt (10)', en: 'bcrypt (10)' }, value: 'bcrypt' },
      { label: { ar: 'Argon2id', en: 'Argon2id' }, value: 'argon2' }
    ]
  },
  metrics: [
    { key: 'rate', label: { ar: 'تخمينات/ثانية', en: 'guesses/sec' } },
    { key: 'dict', label: { ar: 'قائمة 14 مليون', en: '14M dictionary' } },
    { key: 'brute', label: { ar: '8 حروف عشوائية', en: '8 random chars' } }
  ],
  run: function (p) {
    var kind = p.choice || 'md5';
    var table = {
      md5:    { rate: '100 GH/s', dict: '0.14 ثانية', brute: '36 دقيقة', mem: '—',        en: { dict: '0.14 s', brute: '36 min' } },
      sha256: { rate: '20 GH/s',  dict: '0.7 ثانية',  brute: '3 ساعات',  mem: '—',        en: { dict: '0.7 s', brute: '3 hours' } },
      bcrypt: { rate: '25 kH/s',  dict: '9.5 دقيقة',  brute: '87 سنة',   mem: '4 KiB',    en: { dict: '9.5 min', brute: '87 years' } },
      argon2: { rate: '2 kH/s',   dict: '2 ساعة',     brute: '109 سنة',  mem: '19 MiB',   en: { dict: '2 hours', brute: '109 years' } }
    }[kind];
    var weak = kind === 'md5' || kind === 'sha256';
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'SELECT email, password_hash FROM users LIMIT 240000  — from the leaked dump' });
    lines.push({ k: 'log', t: 'hashcat -m ' + (kind === 'md5' ? '0' : kind === 'sha256' ? '1400' : kind === 'bcrypt' ? '3200' : '34000') + ' dump.txt rockyou.txt' });
    lines.push({ k: 'res', t: 'sample: ' + (kind === 'md5' ? '5f4dcc3b5aa765d61d8327deb882cf99' : kind === 'sha256' ? '5e884898da28047151d0e56f8dc62927' : kind === 'bcrypt' ? '$2y$10$Qm9vU2hvcC4xMjM0NTY3ODkwMTIzNA' : '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ') });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'speed  ' + table.rate + '  (single GPU, dictionary mode)' });
      lines.push({ k: 'log', t: 'result 14,344,391-entry list exhausted in ' + table.en.dict + '  ·  8-char random space in ' + table.en.brute });
      lines.push({ k: 'note', t: { ar: weak
        ? 'هاش سريع: الكراكينج بيستغل سرعته. القائمة كلها اتجرّبت في أقل من ثانية، وكل كلمة ضعيفة في الشركة بقت معروفة.'
        : 'الهاش البطيء بيفرض تكلفة على كل تخمين، والقائمة بتاخد وقتًا حقيقيًا. لسه الكلمات الضعيفة بتتكسر — بس التكلفة بقت أعلى بكتير.' } });
      verdict = { ok: weak, text: weak
        ? { ar: 'MD5/SHA‑256: القائمة الكاملة اتكسّرت في أقل من ثانية، وكل كلمة ضعيفة ظهرت.', en: 'MD5/SHA-256: the whole list broke in under a second, and every weak password surfaced.' }
        : { ar: 'الهاش البطيء فرض تكلفة: القائمة بتاخد ' + table.en.dict + '، والكلمات العشوائية بتاخد عقود.', en: 'The slow hash imposed a cost: the list takes ' + table.en.dict + ', and random passwords take decades.' } };
      state = [
        { k: 'format', v: kind },
        { k: 'guess_rate', v: table.rate },
        { k: 'memory_per_hash', v: table.mem },
        { k: 'dictionary_14M', v: table.en.dict },
        { k: 'brute_8_random', v: table.en.brute }
      ];
      metrics = { rate: table.rate, dict: table.en.dict, brute: table.en.brute };
    } else {
      lines.push({ k: 'log', t: 'app  hash = argon2id(password, m=19456, t=2, p=1, salt=random16)' });
      lines.push({ k: 'log', t: 'speed  ~2 kH/s per GPU  ·  memory-hard: parallelism bounded by 19 MiB per guess' });
      lines.push({ k: 'log', t: 'migration  legacy md5 rows re-hashed on next successful login (240,000 → 0 over 30 days)' });
      lines.push({ k: 'note', t: { ar: 'الإعداد الموصى به بيفرض ذاكرة لكل تخمين، فالكارت بيشتغل أقل توازيًا. والهاشات القديمة بتتحوّل تدريجيًا عند الدخول.', en: 'The recommended settings force memory per guess, so a GPU runs with far less parallelism, and old hashes convert gradually at sign-in.' } });
      verdict = { ok: false, text: { ar: 'Argon2id: الكلمات الضعيفة لسه بتتكسر، بس التكلفة بقت عشرات السنين للكلمة العشوائية.', en: 'Argon2id: weak passwords still break, but a random one now costs decades.' } };
      state = [
        { k: 'format', v: 'argon2id (m=19456, t=2, p=1)' },
        { k: 'memory_per_hash', v: '19 MiB' },
        { k: 'dictionary_14M', v: '~2 hours' },
        { k: 'brute_8_random', v: '~109 years' },
        { k: 'migration', v: 're-hash on login' }
      ];
      metrics = { rate: '2 kH/s', dict: '2 hours', brute: '109 years' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

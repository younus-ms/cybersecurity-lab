// المحطة 65 — تحليل الذاكرة: اللي مش مكتوب على القرص.
// الفكرة: العملية الخبيثة ممكن متكونش على القرص أصلًا (حقن، تنفيذ في الذاكرة).
// المحطة بتوريك إيه اللي بتلاقيه في صورة الذاكرة وإيه اللي مش هتلاقيه في القرص.
SEC.define({
  num: 65, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'تحليل الذاكرة: ما لا يوجد على القرص', en: 'Memory analysis: what the disk never shows' },
  subtitle: { ar: 'عمليات، اتصالات، ومفاتيح', en: 'Processes, connections and keys' },
  card: {
    ar: 'كود بيتنفّذ من الذاكرة فقط مش له ملف على القرص. صورة الذاكرة بتوريك العملية وأبيها والاتصالات المفتوحة والمفاتيح — وكل ده بيضيع عند إعادة التشغيل.',
    en: 'Code that runs only in memory has no file on disk. A memory image shows the process, its parent, open connections and keys, all of which disappear on reboot.'
  },
  fact: {
    ar: 'صورة الذاكرة بتجاوب أسئلة القرص مش بيجاوبها: <b>إيه اللي كان شغّال</b> (حتى لو الملف اتمسح)، <b>مين ولّده</b>، <b>مين متصل بمنين</b>، و<b>فيه إيه محقون</b> (ذاكرة مش مربوطة بملف على القرص). أدوات مثل Volatility بتحلّل الصورة وتستخرج العمليات والاتصالات والوحدات المحمّلة.',
    en: 'A memory image answers what the disk cannot: <b>what was running</b> (even if the file was deleted), <b>who spawned it</b>, <b>who is connected where</b>, and <b>what is injected</b> (memory with no backing file). Tools like Volatility parse the image for processes, connections and loaded modules.'
  },
  tryThis: {
    ar: 'جرّب التحليل بالقرص فقط وشوف إيه اللي مش هتلاقيه. بعدها فعّل الدفاع: صورة ذاكرة محلَّلة مع ربطها بأحداث القرص.',
    en: 'Try disk-only analysis and see what you cannot find. Then switch the defence on: a parsed memory image linked to the disk events.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> القرص بيحكي جزء، والذاكرة بتحكي الجزء اللي بيختفي. <b>صورة ذاكرة مبكرة + تحليل مربوط بالقرص</b> هو اللي بيكمّل الصورة.',
    en: '<b>Takeaway:</b> the disk tells part of the story, and memory tells the part that disappears. <b>An early memory image parsed and linked to the disk</b> completes it.'
  },
  source: { label: 'NIST SP 800-86 — Forensic techniques in incident response', url: 'https://csrc.nist.gov/pubs/sp/800/86/final' },
  mitre: 'T1055',
  target: {
    name: { ar: 'صورة ذاكرة من جهاز مصاب', en: 'A memory image from an infected host' },
    url: 'ir://host-ws14/memory.img',
    stack: { ar: 'صورة 12 GB مأخوذة قبل العزل', en: 'a 12 GB image taken before isolation' },
    holds: { ar: 'العمليات والاتصالات والمفاتيح', en: 'processes, connections and keys' }
  },
  control: {
    name: { ar: 'صورة ذاكرة مبكرة ومحلَّلة', en: 'An early, parsed memory image' },
    layer: { ar: 'طبقة التحقيق', en: 'the forensics layer' },
    how: {
      ar: 'الخطة بتحفظ صورة ذاكرة أول ما الحادث يتأكد، وقبل أي عزل أو إعادة تشغيل، وبتتحلّل بأداة معروفة مع مقارنة النتائج بأحداث القرص.',
      en: 'The plan captures a memory image as soon as an incident is confirmed, before isolation or reboot, and parses it with a known tool, cross-checked against the disk events.'
    }
  },
  payload: {
    label: { ar: 'مصدر التحليل', en: 'analysis source' },
    value: 'القرص فقط',
    presets: [
      { label: { ar: 'القرص فقط', en: 'disk only' }, value: 'القرص فقط' },
      { label: { ar: 'ذاكرة فقط', en: 'memory only' }, value: 'ذاكرة فقط' },
      { label: { ar: 'الاتنين مربوطين', en: 'both, linked' }, value: 'الاثنان مربوطان' }
    ]
  },
  metrics: [
    { key: 'procs', label: { ar: 'عمليات', en: 'processes' } },
    { key: 'keys', label: { ar: 'مفاتيح', en: 'keys' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var disk = /القرص فقط/.test(t), mem = /ذاكرة فقط/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'analyse  ' + SEC.ascii(t) + '  ·  question: what ran on host-ws14?' });

    if (!p.defended) {
      if (disk) {
        lines.push({ k: 'log', t: 'filesystem  no malicious executable found  ·  no obvious persistence file' });
        lines.push({ k: 'res', t: 'processes seen: none live  ·  connections: none  ·  conclusion: "nothing to find"' });
        lines.push({ k: 'log', t: 'missed    injected code with no backing file  ·  encryption key held in memory  ·  live C2 socket' });
        verdict = { ok: true, text: { ar: 'القرص مبيّنش حاجة، والهجوم كان في الذاكرة.', en: 'The disk showed nothing, and the attack lived in memory.' } };
        state = [{ k: 'disk_artefacts', v: 'none malicious' }, { k: 'memory', v: 'not analysed' }, { k: 'conclusion', v: 'false negative' }];
        metrics = { procs: '0', keys: '0', code: 'missed' };
      } else {
        lines.push({ k: 'log', t: 'memory  1 unbacked RWX region in svchost.exe (pid 1124)' });
        lines.push({ k: 'log', t: 'memory  open socket to 203.0.113.44:443  ·  AES key in heap' });
        lines.push({ k: 'res', t: 'findings exist, but no disk context: which file, which user, which time' });
        lines.push({ k: 'note', t: { ar: 'الذاكرة قالت فيه هجوم، لكن مش عرفت إمتى ولا إزاي دخل — محتاج ربط بأحداث القرص.', en: 'Memory showed an attack but not when or how it arrived, which needs the disk events.' } });
        verdict = { ok: false, text: { ar: 'لقيت الهجوم، وناقص السياق.', en: 'The attack is found, the context is missing.' } };
        state = [{ k: 'unbacked_region', v: '1 (RWX, svchost)' }, { k: 'socket', v: '203.0.113.44:443' }, { k: 'disk_context', v: 'missing' }];
        metrics = { procs: '1 injected', keys: '1 found', code: 'partial' };
      }
    } else {
      lines.push({ k: 'log', t: 'memory  1 unbacked RWX region in svchost.exe (pid 1124), 64 KB, injected by powershell.exe' });
      lines.push({ k: 'log', t: 'memory  open socket 203.0.113.44:443  ·  AES-256 key + IV recovered from heap' });
      lines.push({ k: 'log', t: 'disk    prefetch + event log show powershell.exe started at 01:20 by explorer.exe' });
      lines.push({ k: 'res   linked: 01:20 powershell → 01:20 injection → 01:21 socket → key recovered' });
      lines.push({ k: 'log', t: 'recovered key  ·  decryption of 412 encrypted files is now possible' });
      verdict = { ok: false, text: { ar: 'الذاكرة والقرص مع بعض: العملية، الحقن، الاتصال، والمفتاح.', en: 'Memory and disk together: the process, the injection, the socket and the key.' } };
      state = [
        { k: 'injected_region', v: '64 KB RWX in svchost' },
        { k: 'socket', v: '203.0.113.44:443' },
        { k: 'keys_recovered', v: 'AES-256 + IV' },
        { k: 'disk_link', v: 'powershell at 01:20' }
      ];
      metrics = { procs: '1 injected', keys: 'recovered', code: 'complete' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

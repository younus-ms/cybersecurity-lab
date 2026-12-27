// المحطة 63 — ترتيب جمع الأدلة: الأسرع في التلاشي أولًا.
// الفكرة: الذاكرة بتضيع في ثواني، والاتصالات في دقايق، والقرص بيفضل. المحطة بتوريك
// إزاي ترتيب الجمع الغلط بيضيّع أهم دليل.
SEC.define({
  num: 63, cat: 'detect', icon: SEC.ICON.detect,
  title: { ar: 'ترتيب جمع الأدلة: الأسرع في التلاشي أولًا', en: 'Collection order: the fastest to vanish goes first' },
  subtitle: { ar: 'ذاكرة، اتصالات، قرص', en: 'Memory, connections, then disk' },
  card: {
    ar: 'لو بدأت بالقرص، الذاكرة بتكون ضاعت. ترتيب التطاير: سجلات الذاكرة والعمليات، الاتصالات الشبكية، الملفات المؤقتة، ثم القرص الكامل.',
    en: 'Start with the disk and the memory is already gone. The order of volatility: memory and process state, network connections, temporary files, then the full disk.'
  },
  fact: {
    ar: 'مبدأ <b>ترتيب التطاير</b>: كل ما الدليل أسرع في التغير، كل ما لازم يتجمع الأول. المعالج والذاكرة (ثواني)، الاتصالات والعمليات (دقايق)، الملفات المؤقتة (ساعات)، القرص (يبقى إلا لو اتغيّر)، والسجلات البعيدة (بتبقى حسب مدة الاحتفاظ).',
    en: 'The <b>order of volatility</b>: the faster evidence changes, the sooner it must be collected. CPU and memory (seconds), connections and processes (minutes), temporary files (hours), the disk (persists unless changed), and remote logs (persist per retention).'
  },
  tryThis: {
    ar: 'جرّب الترتيب المقلوب وشوف إيه اللي ضاع. بعدها فعّل الدفاع: قائمة جمع مرتبة ومكتوبة، وكل خطوة مسجّلة بوقتها.',
    en: 'Try the reversed order and see what is lost. Then switch the defence on: a written, ordered collection list with every step timestamped.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الترتيب جزء من الدليل. <b>ذاكرة ثم اتصالات ثم قرص</b>، وكل خطوة موثّقة بوقتها ومين عملها.',
    en: '<b>Takeaway:</b> order is part of the evidence. <b>Memory, then connections, then disk</b>, with every step timestamped and attributed.'
  },
  source: { label: 'NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response', url: 'https://csrc.nist.gov/pubs/sp/800/86/final' },
  mitre: 'T1055',
  target: {
    name: { ar: 'جهاز مصاب — لسه شغّال', en: 'An infected host, still running' },
    url: 'ir://host-ws14/collect',
    stack: { ar: 'الجهاز حي والاتصالات مفتوحة', en: 'the host is live and its connections are open' },
    holds: { ar: 'كل دليل الحادث', en: 'all the incident evidence' }
  },
  control: {
    name: { ar: 'قائمة جمع مرتبة بالتطاير', en: 'A collection list ordered by volatility' },
    layer: { ar: 'طبقة التحقيق', en: 'the forensics layer' },
    how: {
      ar: 'قائمة جمع معتمدة: صورة ذاكرة، ثم قائمة العمليات والاتصالات، ثم الملفات المؤقتة والسجلات المحلية، ثم صورة القرص — كل خطوة بأداة محددة وهاش موثّق.',
      en: 'An approved list: memory image, then process and connection lists, then temp files and local logs, then a disk image, each step with a named tool and a recorded hash.'
    }
  },
  payload: {
    label: { ar: 'ترتيب الجمع', en: 'collection order' },
    value: 'القرص أولًا',
    presets: [
      { label: { ar: 'القرص أولًا', en: 'disk first' }, value: 'القرص أولًا' },
      { label: { ar: 'السجلات أولًا', en: 'logs first' }, value: 'السجلات أولًا' },
      { label: { ar: 'حسب التطاير', en: 'by volatility' }, value: 'حسب التطاير' }
    ]
  },
  metrics: [
    { key: 'kept', label: { ar: 'أدلة محفوظة', en: 'evidence kept' } },
    { key: 'lost', label: { ar: 'ضاع', en: 'lost' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var disk = /القرص/.test(t), logs = /السجلات/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'collect  host-ws14  ·  order: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (disk) {
        lines.push({ k: 'log', t: 'step 1  full disk image started  ·  45 minutes  ·  host left running' });
        lines.push({ k: 'res', t: 'memory not captured  ·  malicious process exited on its own after 12 minutes' });
        lines.push({ k: 'log', t: 'result  no process list, no network connections, no encryption keys' });
        lines.push({ k: 'note', t: { ar: 'القرص محفوظ بالكامل، وأهم دليل (اللي كان في الذاكرة) ضاع قبل ما تبدأ.', en: 'The disk is fully preserved, and the most important evidence, the memory, was gone before you started.' } });
        verdict = { ok: true, text: { ar: 'بدأت بالدليل اللي بيفضل، وضيّعت اللي بيتلاشى.', en: 'You started with the evidence that persists and lost what vanishes.' } };
        state = [{ k: 'disk', v: 'imaged' }, { k: 'memory', v: 'lost' }, { k: 'connections', v: 'lost' }, { k: 'process_list', v: 'lost' }];
        metrics = { kept: '1 of 4', lost: '3', code: 'reversed' };
      } else if (logs) {
        lines.push({ k: 'log', t: 'step 1  local logs exported  ·  15 minutes' });
        lines.push({ k: 'res', t: 'then memory capture attempted  ·  process already exited  ·  partial image' });
        verdict = { ok: true, text: { ar: 'أفضل من القرص، لكن الذاكرة لسه اتأخرت.', en: 'Better than the disk, but memory was still late.' } };
        state = [{ k: 'logs', v: 'exported' }, { k: 'memory', v: 'partial' }, { k: 'connections', v: 'partly lost' }];
        metrics = { kept: '2 of 4', lost: '2', code: 'late' };
      } else {
        lines.push({ k: 'log', t: 'step 1  memory image (12 GB)  ·  4 minutes' });
        lines.push({ k: 'log', t: 'step 2  process list + open connections + loaded modules' });
        lines.push({ k: 'log', t: 'step 3  temp files, prefetch, local logs' });
        lines.push({ k: 'log', t: 'step 4  disk image  ·  host untouched until this point' });
        lines.push({ k: 'res', t: '4 of 4 evidence sets captured  ·  hashes recorded for each' });
        verdict = { ok: false, text: { ar: 'كل الأدلة اتجمعت بالترتيب الصح.', en: 'All evidence collected in the right order.' } };
        state = [{ k: 'memory', v: '12 GB imaged' }, { k: 'connections', v: 'captured' }, { k: 'disk', v: 'imaged' }];
        metrics = { kept: '4 of 4', lost: '0', code: 'ordered' };
      }
    } else {
      lines.push({ k: 'log', t: 'playbook  FOR-01 collection  ·  ordered by volatility, each step timed and hashed' });
      lines.push({ k: 'log', t: '00:00  memory image  ·  tool: winpmem  ·  sha256 recorded' });
      lines.push({ k: 'log', t: '00:06  process list, netstat, loaded DLLs, scheduled tasks exported' });
      lines.push({ k: 'log', t: '00:14  temp files, prefetch, event logs exported' });
      lines.push({ k: 'log', t: '00:38  disk image  ·  write blocker used  ·  sha256 verified twice' });
      lines.push({ k: 'res   chain of custody form opened  ·  collector, tool version and time on every line' });
      verdict = { ok: false, text: { ar: 'أربع مجموعات أدلة، كل واحدة بهاش ووقت ومسؤول.', en: 'Four evidence sets, each with a hash, a time and an owner.' } };
      state = [
        { k: 'memory', v: 'imaged, hashed' },
        { k: 'volatile', v: 'processes + connections' },
        { k: 'disk', v: 'imaged with a write blocker' },
        { k: 'custody', v: 'form opened, every step signed' }
      ];
      metrics = { kept: '4 of 4', lost: '0', code: 'documented' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

// المحطة 87 — أمن الحاويات: الصورة اللي بتشغّل كل حاجة.
// الفكرة: حاوية بتشتغل بصلاحية الجذر وبصورة فيها حزم قديمة = هروب سهل.
// المحطة بتوريك ثلاث حالات: صورة كاملة كجذر، صورة محدودة، وصورة مقفولة.
SEC.define({
  num: 87, cat: 'cloud', icon: SEC.ICON.cloud,
  title: { ar: 'أمن الحاويات: الصورة والصلاحية', en: 'Container security: the image and the privilege' },
  subtitle: { ar: 'جذر، وأدوات بناء، وحزم قديمة', en: 'Root, build tools and stale packages' },
  card: {
    ar: 'صورة فيها أدوات بناء وحزم قديمة وبتشتغل كجذر مع صلاحية كاملة على النواة: أي ثغرة في التطبيق بتبقى هروبًا للحاوية المضيفة.',
    en: 'An image with build tools, stale packages and a root process with full kernel capability: any app flaw becomes an escape to the host.'
  },
  fact: {
    ar: 'أربع نقاط: <b>الصورة</b> (أساس مصغّر، بلا أدوات بناء، حزم محدّثة)، <b>المستخدم</b> (غير جذر)، <b>الصلاحيات</b> (بلا privileged، ملف نظام ملفات للقراءة فقط، capabilities محدودة)، و<b>الحدود</b> (seccomp، وعدم تركيب مقبس المحرّك). كل نقطة بتقلل مسار الهروب.',
    en: 'Four points: the <b>image</b> (minimal base, no build tools, updated packages), the <b>user</b> (not root), the <b>privileges</b> (no privileged flag, read-only filesystem, limited capabilities), and the <b>limits</b> (seccomp, no docker socket mount). Each one shortens the escape path.'
  },
  tryThis: {
    ar: 'جرّب الحالات الثلاثة وشوف مين بيوصل للمضيف. بعدها فعّل الدفاع: صورة مصغّرة، مستخدم غير جذر، وقيود صريحة.',
    en: 'Try the three states and see which reaches the host. Then switch the defence on: a minimal image, a non-root user and explicit restrictions.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> الحاوية مش صندوق رمل افتراضيًا. <b>صورة مصغّرة + غير جذر + قيود صريحة</b> هو اللي بيمنع الهروب.',
    en: '<b>Takeaway:</b> a container is not a sandbox by default. <b>A minimal image + non-root + explicit restrictions</b> is what prevents escape.'
  },
  source: { label: 'OWASP Docker Security Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html' },
  mitre: 'T1610',
  target: {
    name: { ar: 'حاوية تطبيق على مضيف مشترك', en: 'An app container on a shared host' },
    url: 'docker://api-gateway:1.4',
    stack: { ar: 'صورة كاملة، مستخدم جذر', en: 'a full image, running as root' },
    holds: { ar: 'بقية الحاويات والمضيف', en: 'the other containers and the host' }
  },
  control: {
    name: { ar: 'صورة مصغّرة وقيود صريحة', en: 'A minimal image with explicit restrictions' },
    layer: { ar: 'طبقة السحابة', en: 'the cloud layer' },
    how: {
      ar: 'صورة أساس مصغّرة بلا أدوات بناء، مستخدم غير جذر، نظام ملفات للقراءة فقط، إسقاط كل الـcapabilities، seccomp افتراضي، وعدم تركيب مقبس المحرّك أو مسارات المضيف.',
      en: 'A minimal base image with no build tools, a non-root user, a read-only filesystem, all capabilities dropped, the default seccomp profile, and no docker socket or host path mounts.'
    }
  },
  payload: {
    label: { ar: 'إعداد الحاوية', en: 'container config' },
    value: 'كاملة كجذر',
    presets: [
      { label: { ar: 'كاملة كجذر', en: 'full, as root' }, value: 'كاملة كجذر' },
      { label: { ar: 'غير جذر بلا قيود', en: 'non-root, no limits' }, value: 'غير جذر بلا قيود' },
      { label: { ar: 'مصغّرة ومقفولة', en: 'minimal and locked' }, value: 'مصغّرة ومقفولة' }
    ]
  },
  metrics: [
    { key: 'escape', label: { ar: 'هروب', en: 'escape' } },
    { key: 'host', label: { ar: 'المضيف', en: 'host' } },
    { key: 'code', label: { ar: 'الحالة', en: 'state' } }
  ],
  run: function (p) {
    var t = (p.payload || '').trim();
    var full = /كاملة/.test(t), nonroot = /غير جذر/.test(t);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'exploit  RCE in api-gateway  ·  container: ' + SEC.ascii(t) });

    if (!p.defended) {
      if (full) {
        lines.push({ k: 'log', t: 'whoami  root  ·  image: node:18 (full, with curl, git, apt)' });
        lines.push({ k: 'log', t: 'capabilities  all  ·  /var/run/docker.sock mounted  ·  fs writable' });
        lines.push({ k: 'res', t: 'docker socket → list all containers → exec into the database container' });
        lines.push({ k: 'log', t: 'host  /etc/shadow read via a mounted host path  ·  persistence: new container from a public image' });
        verdict = { ok: true, text: { ar: 'هروب كامل: من حاوية واحدة لكل المضيف.', en: 'Full escape: from one container to the whole host.' } };
        state = [{ k: 'user', v: 'root' }, { k: 'caps', v: 'all' }, { k: 'docker_socket', v: 'mounted' }, { k: 'host_access', v: 'yes' }];
        metrics = { escape: 'yes', host: 'compromised', code: 'critical' };
      } else if (nonroot) {
        lines.push({ k: 'log', t: 'whoami  app  ·  image: node:18-slim  ·  no docker socket' });
        lines.push({ k: 'log', t: 'capabilities  default  ·  fs writable  ·  no seccomp profile' });
        lines.push({ k: 'res', t: 'no direct escape  ·  a kernel flaw with default caps is still reachable' });
        verdict = { ok: true, text: { ar: 'غير جذر بيصعّب الهروب، والصلاحيات الافتراضية لسه واسعة.', en: 'Non-root makes escape harder, and default capabilities are still wide.' } };
        state = [{ k: 'user', v: 'app (non-root)' }, { k: 'caps', v: 'default set' }, { k: 'seccomp', v: 'unconfined' }];
        metrics = { escape: 'hard', host: 'safe so far', code: 'better' };
      } else {
        lines.push({ k: 'log', t: 'whoami  app  ·  fs read-only  ·  caps dropped  ·  seccomp default' });
        lines.push({ k: 'res', t: 'write attempts denied  ·  no socket  ·  no host paths  ·  escape not available' });
        verdict = { ok: false, text: { ar: 'القيود مقفولة: مفيش مسار هروب متاح.', en: 'The restrictions are closed: no escape path available.' } };
        state = [{ k: 'user', v: 'app' }, { k: 'fs', v: 'read-only' }, { k: 'caps', v: 'dropped' }, { k: 'seccomp', v: 'default' }];
        metrics = { escape: 'no', host: 'safe', code: 'contained' };
      }
    } else {
      lines.push({ k: 'log', t: 'image  distroless, no shell, no package manager  ·  scanned: 0 critical CVEs' });
      lines.push({ k: 'log', t: 'runtime  non-root, read-only rootfs, all caps dropped, seccomp default, no host mounts' });
      lines.push({ k: 'log', t: 'policy  admission controller rejects privileged pods and socket mounts' });
      lines.push({ k: 'res   RCE contained inside the container  ·  no host reach  ·  pod killed by policy on anomaly' });
      lines.push({ k: 'siem   container escape attempt → alert  ·  privileged pod request → denied at admission' });
      verdict = { ok: false, text: { ar: 'الاختراق فضل جوّه الحاوية، والمضيف سليم.', en: 'The breach stayed inside the container, and the host is intact.' } };
      state = [
        { k: 'image', v: 'distroless, scanned' },
        { k: 'user', v: 'non-root' },
        { k: 'capabilities', v: 'dropped' },
        { k: 'admission', v: 'privileged rejected' }
      ];
      metrics = { escape: 'no', host: 'safe', code: 'isolated' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

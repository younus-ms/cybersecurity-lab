// المحطة 19 — حقن القوالب (SSTI): اسمك بيتنفّذ كتعبير.
// الفكرة: الاسم بيتدمج في نص القالب قبل الترجمة، فالقالب بيفسّره كتعبير ويحسبه.
// الدفاع: القالب ثابت والبيانات بتتبعت كمتغيّرات سياق، مع بيئة قوالب مقيّدة.
SEC.define({
  num: 19, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'حقن القوالب: {{7*7}} بترجّع 49', en: 'Template injection: {{7*7}} comes back as 49' },
  subtitle: { ar: 'الاسم اتحوّل لكود', en: 'the name became code' },
  card: {
    ar: 'صفحة الترحيب بتبني نص القالب بالاسم قبل الترجمة. حط تعبيرًا في الاسم، والمحرّك بيحسبه — ومن هنا تقدر توصل لمتغيّرات التطبيق ومفتاحه.',
    en: 'The greeting page builds the template text with your name before rendering. Put an expression in the name and the engine evaluates it, which is the way into the app\'s variables and its secret key.'
  },
  fact: {
    ar: 'الفرق بين <code>render_template_string("Hello " + name)</code> و<code>render_template_string("Hello {{ name }}", name=name)</code> هو الفرق بين «النص بيانات» و«النص كود». في الأولى <code>{{7*7}}</code> بيتحسب؛ وفي التانية بيظهر كما هو. ومن التعبير تقدر توصل لـ<code>config</code> اللي فيه <code>SECRET_KEY</code>.',
    en: 'The difference between <code>render_template_string("Hello " + name)</code> and <code>render_template_string("Hello {{ name }}", name=name)</code> is the difference between "text as data" and "text as code". In the first, <code>{{7*7}}</code> is computed; in the second it prints literally. From an expression you can reach <code>config</code>, which holds <code>SECRET_KEY</code>.'
  },
  tryThis: {
    ar: 'جرّب <code>{{7*7}}</code> وشوف 49. بعدها <code>{{config}}</code>. بعدين فعّل الدفاع: نفس الحمولة بتظهر كنص، لأن القالب بقى ثابت والاسم بقى متغيّرًا.',
    en: 'Try <code>{{7*7}}</code> and see 49, then <code>{{config}}</code>. Then switch the defence on: the same payload prints as text, because the template is fixed and the name is a variable.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> القوالب للعرض مش للبناء. <b>القالب ثابت دايمًا</b> والمدخل بيتحط في متغيّر سياق. ولو لازم تسمح بتعبيرات، فبيئة قوالب مقيّدة (sandbox) — مش محرّك كامل.',
    en: '<b>Takeaway:</b> templates are for rendering, not for building. <b>The template is always fixed</b> and input goes into a context variable. If you must allow expressions, use a sandboxed environment, not the full engine.'
  },
  source: { label: 'OWASP Cheat Sheet — Injection Prevention (template engines)', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html' },
  mitre: 'T1059.006',
  target: {
    name: { ar: 'متجر نور — صفحة الترحيب', en: 'Noor Shop — welcome page' },
    url: 'https://shop.example/greet?name=',
    stack: { ar: 'Flask + Jinja2، النص بيتدمج قبل الترجمة', en: 'Flask + Jinja2, text concatenated before rendering' },
    holds: { ar: 'إعدادات التطبيق ومفتاح التوقيع في config', en: 'app configuration and the signing key in config' }
  },
  control: {
    name: { ar: 'قالب ثابت + متغيّر سياق', en: 'Fixed template + context variable' },
    layer: { ar: 'طبقة العرض', en: 'the rendering layer' },
    how: {
      ar: 'القالب ثابت في ملف: <code>Hello {{ name }}</code>، والاسم بيتبعت كـ<code>name=</code> في السياق. المحرّك بيعرض القيمة كبيانات ولا يفسّر محتواها كتعبير.',
      en: 'The template is fixed in a file: <code>Hello {{ name }}</code>, and the name travels as <code>name=</code> in the context. The engine renders the value as data and never interprets its content as an expression.'
    }
  },
  payload: {
    label: { ar: 'الاسم في الرابط', en: 'the name in the URL' },
    value: '{{7*7}}',
    presets: [
      { label: { ar: 'حساب', en: 'arithmetic' }, value: '{{7*7}}' },
      { label: { ar: 'قراءة config', en: 'read config' }, value: '{{config}}' },
      { label: { ar: 'اسم عادي', en: 'an ordinary name' }, value: 'سارة' }
    ]
  },
  metrics: [
    { key: 'eval', label: { ar: 'اتفسّر كتعبير', en: 'evaluated' } },
    { key: 'secret', label: { ar: 'مفتاح ظهر', en: 'key exposed' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var name = (p.payload || '').trim();
    var expr = /\{\{.*?\}\}|\{%.*?%\}/.test(name);
    var config = /config/i.test(name);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'GET /greet?name=' + encodeURIComponent(name) + ' HTTP/1.1' });

    if (!p.defended) {
      lines.push({ k: 'log', t: 'app  render_template_string("Hello ' + name.slice(0, 40) + '")' });
      if (expr) {
        var out = config
          ? 'Hello &lt;Config {&#39;SECRET_KEY&#39;: &#39;s3cr3t-fl4sk-k3y&#39;, &#39;DB_URI&#39;: &#39;mysql://app:…@db&#39;, &#39;DEBUG&#39;: False}&gt;'
          : 'Hello 49';
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: out });
        lines.push({ k: 'log', t: 'jinja2  expression evaluated at render time' });
        lines.push({ k: 'note', t: { ar: 'التعبير اتحسب جوه المحرّك. ومن هنا الطريق لـconfig ومفتاح التوقيع، وبعدها تزوير جلسات.', en: 'The expression was computed inside the engine. From here the route runs to config and the signing key, and from there to forged sessions.' } });
        verdict = { ok: true, text: config
          ? { ar: 'config ظهر: SECRET_KEY وDB_URI. المفتاح ده بيوقّع الجلسات — يعني تزوير جلسة مدير.', en: 'config came back: SECRET_KEY and DB_URI. That key signs sessions, which means a forged admin session.' }
          : { ar: 'التعبير اتحسب: المحرّك بيعامل الاسم كقالب مش كبيانات.', en: 'The expression was computed: the engine treats the name as a template, not as data.' } };
        state = config
          ? [
              { k: 'expression', v: name.slice(0, 40) },
              { k: 'result', v: 'Config object rendered' },
              { k: 'SECRET_KEY', v: 's3cr3t-fl4sk-k3y' },
              { k: 'impact', v: 'sign a session cookie with role=admin' }
            ]
          : [
              { k: 'expression', v: '{{7*7}}' },
              { k: 'rendered', v: 'Hello 49' },
              { k: 'next', v: '{{config}} or {{ self.__init__.__globals__ }}' }
            ];
        metrics = { eval: '✔', secret: config ? '✔' : '—', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  Hello ' + name });
        lines.push({ k: 'note', t: { ar: 'اسم عادي: مفيش تعبير. جرّب {{7*7}}.', en: 'An ordinary name: no expression. Try {{7*7}}.' } });
        verdict = { ok: false, text: { ar: 'نص عادي: اتعرض زي ما هو.', en: 'Plain text: rendered as written.' } };
        state = [{ k: 'rendered', v: 'Hello ' + name }];
        metrics = { eval: '—', secret: '—', code: '200' };
      }
    } else {
      lines.push({ k: 'log', t: 'app  render_template("greet.html", name=name)   # template is fixed on disk' });
      lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
      lines.push({ k: 'res', t: 'Hello ' + name.slice(0, 60) });
      if (expr) {
        lines.push({ k: 'log', t: 'jinja2  autoescape=on  ·  value printed, not evaluated' });
      }
      lines.push({ k: 'note', t: { ar: 'الاسم نزل كقيمة في سياق القالب، فالتعبير اتعرض كنص. مفيش تنفيذ ومفيش config.', en: 'The name arrived as a value in the template context, so the expression printed as text. No evaluation and no config.' } });
      verdict = { ok: false, text: { ar: 'التعبير اتعرض كنص: القالب ثابت والبيانات ما بقتش كود.', en: 'The expression printed as text: the template is fixed and the data is no longer code.' } };
      state = [
        { k: 'template', v: 'greet.html: "Hello {{ name }}"' },
        { k: 'context', v: 'name = ' + name.slice(0, 30) },
        { k: 'autoescape', v: 'on' },
        { k: 'evaluated', v: 'no' }
      ];
      metrics = { eval: '—', secret: '—', code: '200' };
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

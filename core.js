// ==========================================================================
// مختبر الأمن السيبراني — المحرّك الأساسي (core)
// Cybersecurity Lab — core engine
//
// المسؤوليات:
//   1) تسجيل المحطات: كل محطة ملف مستقل ينادي SEC.define({...}) وقت التحميل.
//   2) اللغة: عربي/إنجليزي مع حفظ اختيار المستخدم على جهازه (localStorage).
//   3) التنقّل: الصفحة الرئيسية والفهرس (#/)، والمحطة (#/s12) عبر الـ hash.
//   4) الهيكل المشترك لكل محطة: بطاقة الهدف، حقل الحمولة، مفتاح الدفاع،
//      زر تشغيل الهجوم، لافتة النتيجة، وحدة «الطلب/الاستجابة/السجل/الحالة»،
//      وبطاقات الأرقام.
//   5) صندوق الرمل: كل محطة تحاكي هدفًا وهميًا داخل الصفحة. لا يوجد أي اتصال
//      بالشبكة ولا أي أمر حقيقي — الناتج كله نصوص تُبنى في المتصفح.
// ==========================================================================
(function () {
  'use strict';

  var LAB = (window.SEC = window.SEC || { stations: [] });

  // سجل المحطات: الترتيب على الشاشة يعتمد على s.num لا على ترتيب التحميل.
  LAB.define = function (s) { LAB.stations.push(s); };

  var LS_LANG = 'cyberlab.lang';
  var DEFAULT_LANG = 'ar';   // الافتراضي عند أول تشغيل: العربية

  // اللغة الحالية: ?lang=ar|en في العنوان (مفيدة للعرض على بروجكتور)،
  // وإلا المحفوظ على الجهاز، وإلا العربية. أي اختيار جديد يُحفظ كافتراضي.
  LAB.lang = (function () {
    try {
      var forced = new URLSearchParams(location.search).get('lang');
      if (forced === 'ar' || forced === 'en') return forced;
    } catch (e) {}
    try { return localStorage.getItem(LS_LANG) || DEFAULT_LANG; } catch (e) { return DEFAULT_LANG; }
  })();

  LAB.t = function (ar, en) { return LAB.lang === 'ar' ? ar : en; };

  // كل نص في المحطات يُكتب ككائن {ar,en} حتى تبقى ثنائية اللغة بدون تكرار منطق.
  LAB.pick = function (o) {
    if (o == null) return '';
    if (typeof o === 'string') return o;
    return o[LAB.lang] != null ? o[LAB.lang] : o.en;
  };

  // تنسيق الأرقام: فاصلة آلاف ومنازل عشرية محددة.
  LAB.fmt = function (v, d) {
    if (v == null || v === '' || (typeof v === 'number' && isNaN(v))) return '—';
    var n = Number(v);
    if (isNaN(n)) return String(v);
    var s = (d == null) ? String(Math.round(n)) : n.toFixed(d);
    return s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  };

  // أيقونات SVG مضمّنة (بدون ملفات خارجية).
  var ICON = {
    spark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/><circle cx="12" cy="12" r="3.2"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M15 18l-6-6 6-6"/></svg>',
    next: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9 6l6 6-6 6"/></svg>',
    grid: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><rect x="3.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.6"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.6"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.6"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5.5c0 4.4-2.9 7.8-7 9.5-4.1-1.7-7-5.1-7-9.5V6l7-3z"/><path d="M9 12.2l2.1 2.1L15.2 10"/></svg>',
    web: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.4 3.6 5.3 3.6 8.5S14.4 18.1 12 20.5c-2.4-2.4-3.6-5.3-3.6-8.5S9.6 5.9 12 3.5z"/></svg>',
    identity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="8.5" r="3.4"/><path d="M5 20c0-3.3 3.1-5.6 7-5.6s7 2.3 7 5.6"/></svg>',
    network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><rect x="3" y="14" width="6" height="6" rx="1.4"/><rect x="15" y="14" width="6" height="6" rx="1.4"/><rect x="9" y="3.5" width="6" height="6" rx="1.4"/><path d="M12 9.5V14M6 14v-2h12v2"/></svg>',
    malware: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><ellipse cx="12" cy="13" rx="6.5" ry="5.5"/><path d="M12 7.5V4M8.5 5l1.2 2.2M15.5 5l-1.2 2.2M5.5 11H2.5M21.5 11h-3M6 16.5l-2 2M18 16.5l2 2"/><circle cx="9.8" cy="12" r=".9" fill="currentColor"/><circle cx="14.2" cy="12" r=".9" fill="currentColor"/></svg>',
    detect: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M2.5 12s3.6-6.5 9.5-6.5S21.5 12 21.5 12s-3.6 6.5-9.5 6.5S2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/></svg>',
    govern: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3.5l8 3.2H4l8-3.2z"/><path d="M6 8v8M10 8v8M14 8v8M18 8v8M4 20h16"/></svg>',
    cloud: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M7.2 18.5h9.6a3.7 3.7 0 0 0 .5-7.4 5.4 5.4 0 0 0-10.4-1.4 3.9 3.9 0 0 0 .3 8.8z"/></svg>',
    human: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><circle cx="12" cy="8" r="3.2"/><path d="M4.5 20c0-3.6 3.4-6.2 7.5-6.2s7.5 2.6 7.5 6.2"/><path d="M17.5 4.5l3 3M20.5 4.5l-3 3"/></svg>'
  };
  LAB.ICON = ICON;

  // تصنيفات المحطات الثمانية. الفهرس يستخدمها للفلترة، وكل محطة تعلن تصنيفها.
  LAB.CATS = [
    { id: 'web',      ar: 'هجمات الويب',        en: 'Web attacks',        color: '#37d6c2', icon: ICON.web },
    { id: 'identity', ar: 'الهوية والوصول',      en: 'Identity & access',  color: '#9a8cf8', icon: ICON.identity },
    { id: 'network',  ar: 'الشبكة والاعتراض',    en: 'Network & interception', color: '#4aa8e0', icon: ICON.network },
    { id: 'malware',  ar: 'البرمجيات الخبيثة',   en: 'Malware & endpoint', color: '#ef6472', icon: ICON.malware },
    { id: 'detect',   ar: 'الكشف والاستجابة',    en: 'Detection & response', color: '#f7b23f', icon: ICON.detect },
    { id: 'govern',   ar: 'الحكم والمخاطر',      en: 'Governance & risk',  color: '#5bd97a', icon: ICON.govern },
    { id: 'cloud',    ar: 'السحابة وسلسلة التوريد', en: 'Cloud & supply chain', color: '#7fd1f0', icon: ICON.cloud },
    { id: 'human',    ar: 'العامل البشري',       en: 'The human layer',    color: '#e8a0c8', icon: ICON.human }
  ];
  LAB.cat = function (id) {
    for (var i = 0; i < LAB.CATS.length; i++) if (LAB.CATS[i].id === id) return LAB.CATS[i];
    return { id: id || '', ar: '', en: '', color: '#93a6c0', icon: ICON.spark };
  };

  var app = document.getElementById('app');
  var cleanups = [];      // دوال تنظيف تسجلها المحطات (مؤقتات، أحداث)
  var runToken = 0;       // لتمييز آخر تشغيل وإلغاء العرض التدريجي القديم

  function stopAll() {
    runToken++;
    cleanups.forEach(function (fn) { try { fn(); } catch (e) {} });
    cleanups = [];
  }

  /* ---------------- أدوات صغيرة تُستخدم داخل المحطات ---------------- */
  function el(tag, cls, html) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (html != null) e.innerHTML = html;
    return e;
  }
  // سطر تقني: يبقى دائمًا من اليسار لليمين حتى في الواجهة العربية،
  // لأن الطلبات والسجلات وأسماء الملفات تُقرأ LTR.
  function codeLine(text) {
    var d = el('div', 'ln');
    d.textContent = text;
    return d;
  }

  // الأسطر التقنية إنجليزي فقط: تأخذ قيمة الحمولة وتُبقي الحروف اللاتينية
  // والأرقام والرموز، وتحذف أي حروف عربية، لأن السجل الحقيقي لا يحتوي عربيًا.
  SEC.ascii = function (v) {
    var out = String(v == null ? '' : v).replace(/[^\x20-\x7E]/g, ' ').replace(/\s+/g, ' ').trim();
    return out || 'custom';
  };

  /* ---------------- صندوق الرمل: الهيكل المشترك لكل محطة ---------------- */
  // كل محطة تعطينا وصفًا (spec) ودالة run() ترجّع الأسطر والنتيجة.
  // هنا نبني الواجهة ونشغّل الدالة عند الضغط، مرتين: مرة بدون الدفاع
  // ومرة والدفاع مفعّل، مع الاحتفاظ بنتيجة كل تشغيل للمقارنة.
  function buildArena(host, spec) {
    var state = {
      payload: spec.payload ? spec.payload.value || '' : '',
      knob: spec.knob ? spec.knob.value : null,
      choice: spec.choice ? spec.choice.options[0].value : null,
      defended: false
    };
    var last = { off: null, on: null };

    var wrap = el('div', 'arena');

    /* شريط الهدف: اسم الهدف الوهمي وعنوانه ونوعه */
    var bar = el('div', 'tgtbar');
    var tName = LAB.pick(spec.target.name);
    bar.innerHTML =
      '<span class="tgt-dot"></span>' +
      '<span class="tgt-name">' + tName + '</span>' +
      '<span class="tgt-url">' + (spec.target.url || '') + '</span>' +
      '<span class="tgt-tag">' + LAB.t('هدف وهمي داخل الصفحة', 'dummy target, inside this page') + '</span>';
    wrap.appendChild(bar);

    /* حقل الحمولة: نص يكتبه المتدرّب، مع اختيارات جاهزة */
    var payloadInput = null;
    if (spec.payload) {
      var prow = el('div', 'prow');
      var plabel = el('label', 'plab', LAB.pick(spec.payload.label));
      payloadInput = el('input', 'pin');
      payloadInput.type = 'text';
      // القيمة المنطقية تبقى في state.payload، والمعروض في الصندوق هو عنوان
      // الخيار بلغة الواجهة، فالواجهة الإنجليزية ما تعرضش نصًا عربيًا.
      var shownLabel = null;
      if (spec.payload.presets) {
        spec.payload.presets.forEach(function (pr) {
          if (pr.value === state.payload) shownLabel = LAB.pick(pr.label);
        });
      }
      payloadInput.value = shownLabel || state.payload;
      payloadInput.spellcheck = false;
      payloadInput.setAttribute('dir', 'ltr');
      plabel.appendChild(payloadInput);
      prow.appendChild(plabel);
      if (spec.payload.presets && spec.payload.presets.length) {
        var pset = el('div', 'presets');
        spec.payload.presets.forEach(function (pr) {
          var b = el('button', 'preset');
          b.type = 'button';
          b.textContent = LAB.pick(pr.label);
          b.addEventListener('click', function () {
            state.payload = pr.value;
            payloadInput.value = LAB.pick(pr.label) || pr.value;
            run();
          });
          pset.appendChild(b);
        });
        prow.appendChild(pset);
      }
      payloadInput.addEventListener('input', function () { state.payload = payloadInput.value; });
      payloadInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
      wrap.appendChild(prow);
    }

    /* متغيّر رقمي (منزلق) إن احتاجت المحطة */
    if (spec.knob) {
      var krow = el('div', 'krow');
      var khead = el('div', 'khead');
      var kname = el('span', 'klab', LAB.pick(spec.knob.label));
      var kval = el('span', 'kval');
      khead.appendChild(kname); khead.appendChild(kval);
      var kinput = el('input', 'range');
      kinput.type = 'range';
      kinput.min = spec.knob.min; kinput.max = spec.knob.max;
      kinput.step = spec.knob.step == null ? 1 : spec.knob.step;
      kinput.value = state.knob;
      var kfmt = spec.knob.format || function (v) { return LAB.fmt(v); };
      kval.textContent = kfmt(Number(kinput.value));
      kinput.addEventListener('input', function () {
        state.knob = Number(kinput.value);
        kval.textContent = kfmt(state.knob);
      });
      krow.appendChild(khead); krow.appendChild(kinput);
      wrap.appendChild(krow);
    }

    /* اختيار من عدة خيارات إن احتاجت المحطة */
    if (spec.choice) {
      var crow = el('div', 'krow');
      crow.appendChild(el('div', 'klab', LAB.pick(spec.choice.label)));
      var seg = el('div', 'seg');
      var btns = spec.choice.options.map(function (op) {
        var b = el('button', 'seg-btn', LAB.pick(op.label));
        b.type = 'button';
        b.addEventListener('click', function () {
          state.choice = op.value;
          btns.forEach(function (x) { x.classList.remove('on'); });
          b.classList.add('on');
          run();
        });
        seg.appendChild(b);
        return b;
      });
      btns[0].classList.add('on');
      crow.appendChild(seg);
      wrap.appendChild(crow);
    }

    /* شريط التشغيل والدفاع */
    var ctl = el('div', 'runbar');
    var runBtn = el('button', 'runbtn', '<span class="rb-ic">▶</span>' + LAB.t('شغّل الهجوم', 'Run the attack'));
    runBtn.type = 'button';
    var dsw = el('button', 'dswitch');
    dsw.type = 'button';
    function paintSwitch() {
      dsw.className = 'dswitch' + (state.defended ? ' on' : '');
      dsw.innerHTML = '<span class="ds-knob"></span><span class="ds-txt">' +
        LAB.t('الدفاع: ', 'Defence: ') + '<b>' + (state.defended ? LAB.t('مفعّل', 'ON') : LAB.t('مقفول', 'OFF')) + '</b></span>';
    }
    paintSwitch();
    dsw.addEventListener('click', function () {
      state.defended = !state.defended;
      paintSwitch();
      paintControl();
      run();
    });
    ctl.appendChild(runBtn);
    ctl.appendChild(dsw);
    wrap.appendChild(ctl);

    /* لافتة النتيجة + شرائح آخر محاولتين */
    var verdict = el('div', 'verdict');
    var chips = el('div', 'runhist');
    chips.innerHTML = '<span class="rh' + '" data-k="off">' + LAB.t('بدون دفاع', 'no defence') + ': —</span>' +
                      '<span class="rh" data-k="on">' + LAB.t('بالدفاع', 'with defence') + ': —</span>';
    wrap.appendChild(verdict);
    wrap.appendChild(chips);

    /* وحدة العرض: أسطر الطلب/الاستجابة/السجل/الحالة */
    var consoleEl = el('div', 'console');
    var legend = el('div', 'legend');
    legend.innerHTML =
      '<span><i style="background:#37d6c2"></i>' + LAB.t('الطلب', 'request') + '</span>' +
      '<span><i style="background:#eaf1fa"></i>' + LAB.t('الاستجابة', 'response') + '</span>' +
      '<span><i style="background:#f7b23f"></i>' + LAB.t('السجل', 'log') + '</span>' +
      '<span><i style="background:#9a8cf8"></i>' + LAB.t('الحالة', 'state') + '</span>';
    wrap.appendChild(legend);
    wrap.appendChild(consoleEl);

    /* جدول الحالة (اختياري): صفوف مفتاح/قيمة تُعاد من run() */
    var stateBox = el('div', 'statebox');
    wrap.appendChild(stateBox);

    /* بطاقات الأرقام */
    var metricsWrap = el('div', 'metrics');
    wrap.appendChild(metricsWrap);
    var metricEls = {};
    (spec.metrics || []).forEach(function (m) {
      var tile = el('div', 'metric');
      tile.innerHTML = '<div class="m-val"><span class="m-num">—</span><span class="m-unit">' + LAB.pick(m.unit || { ar: '', en: '' }) + '</span></div>' +
                       '<div class="m-lab">' + LAB.pick(m.label) + '</div>';
      metricsWrap.appendChild(tile);
      metricEls[m.key] = tile.querySelector('.m-num');
    });

    host.appendChild(wrap);

    function paintChips() {
      chips.querySelector('[data-k="off"]').innerHTML = LAB.t('بدون دفاع', 'no defence') + ': ' +
        (last.off == null ? '—' : (last.off.ok ? '<b class="bad">' + LAB.t('نجح', 'succeeded') + '</b>' : '<b class="good">' + LAB.t('فشل', 'failed') + '</b>'));
      chips.querySelector('[data-k="on"]').innerHTML = LAB.t('بالدفاع', 'with defence') + ': ' +
        (last.on == null ? '—' : (last.on.ok ? '<b class="bad">' + LAB.t('نجح', 'succeeded') + '</b>' : '<b class="good">' + LAB.t('فشل', 'failed') + '</b>'));
    }

    // يعرض الأسطر واحدًا بعد الآخر بسرعة (45 مللي) حتى تُقرأ كأنها تتنفّس،
    // مع إلغاء أي عرض قديم لو ضغط المتدرّب تاني بسرعة.
    function reveal(lines, token, done) {
      var i = 0;
      function step() {
        if (token !== runToken) return;
        if (i >= lines.length) { if (done) done(); return; }
        var l = lines[i++];
        var d = el('div', 'ln ' + (l.k || 'res'));
        if (l.k === 'note') {
          d.className = 'ln note';
          d.textContent = LAB.pick(l.t);
        } else {
          d.textContent = l.t;
        }
        consoleEl.appendChild(d);
        consoleEl.scrollTop = consoleEl.scrollHeight;
        var t = setTimeout(step, l.pause == null ? 45 : l.pause);
        cleanups.push(function () { clearTimeout(t); });
      }
      step();
    }

    function run() {
      var token = ++runToken;
      var out;
      try {
        out = spec.run({ payload: state.payload, defended: state.defended, knob: state.knob, choice: state.choice });
      } catch (err) {
        consoleEl.innerHTML = '';
        consoleEl.appendChild(codeLine('station error: ' + err.message));
        return;
      }
      last[state.defended ? 'on' : 'off'] = out.verdict;
      paintChips();

      // اللافتة: نجاح الهجوم بالأحمر، والمنع بالأخضر مع اسم الضابط الذي منعه.
      verdict.className = 'verdict ' + (out.verdict.ok ? 'bad' : 'good');
      verdict.innerHTML = '<span class="v-ic">' + (out.verdict.ok ? '✗' : '✓') + '</span>' +
        '<span class="v-tx"><b>' + (out.verdict.ok ? LAB.t('الهجوم نجح', 'The attack worked') : LAB.t('الهجوم فشل — الدفاع منعه', 'The attack failed — the control stopped it')) + '</b>' +
        '<span class="v-sub">' + LAB.pick(out.verdict.text || { ar: '', en: '' }) + '</span></span>' +
        (state.defended ? '<span class="v-tag">' + LAB.t('الدفاع', 'defence') + ': ' + LAB.pick(spec.control.name) + '</span>' : '');

      consoleEl.innerHTML = '';
      stateBox.innerHTML = '';
      stateBox.style.display = 'none';
      reveal(out.lines || [], token, function () {
        if (out.state && out.state.length) {
          stateBox.style.display = 'block';
          var tbl = el('table', 'stbl');
          out.state.forEach(function (row) {
            var tr = el('tr');
            tr.appendChild(el('th', null, row.k));
            var td = el('td');
            td.textContent = row.v;
            tr.appendChild(td);
            tbl.appendChild(tr);
          });
          stateBox.appendChild(tbl);
        }
      });

      if (out.metrics) {
        Object.keys(out.metrics).forEach(function (k) {
          if (metricEls[k]) metricEls[k].textContent = out.metrics[k];
        });
      }
      if (spec.onRun) spec.onRun(out, state);
    }

    runBtn.addEventListener('click', run);

    /* بطاقة الدفاع في العمود الجانبي تتغيّر مع المفتاح */
    var controlCard = document.getElementById('ctlCard');
    function paintControl() {
      if (!controlCard) return;
      controlCard.classList.toggle('armed', state.defended);
      var s = controlCard.querySelector('.cc-state');
      if (s) s.textContent = state.defended ? LAB.t('مفعّل الآن', 'currently ON') : LAB.t('مقفول الآن', 'currently OFF');
    }
    paintControl();

    // للعرض على بروجكتور أو لقطة شاشة: ?auto=attack يشغّل الهجوم فورًا،
    // و?auto=defence يفعّل الدفاع ويشغّله. نفس الزر، من غير أي مسار خاص.
    var auto = null;
    try { auto = new URLSearchParams(location.search).get('auto'); } catch (e) {}
    if (auto === 'attack') setTimeout(run, 120);
    if (auto === 'defence') { state.defended = true; paintSwitch(); paintControl(); setTimeout(run, 120); }

    return { run: run, state: state, paintControl: paintControl };
  }

  /* ---------------- الترويسة والفهرس ---------------- */
  function headerHTML() {
    return '<header class="topbar"><div class="wrap topbar-in">' +
      '<a class="brand" href="#/" style="color:inherit"><span class="dot"></span>' +
      '<span><span class="bt">' + LAB.t('مختبر الأمن السيبراني', 'Cybersecurity Lab') + '</span>' +
      '<span class="bs">' + LAB.t('١٠٠ محطة · هجوم ودفاع', '100 STATIONS · ATTACK & DEFENCE') + '</span></span></a>' +
      '<span class="spacer"></span>' +
      '<div class="langswitch">' +
      '<button data-lang="ar" class="' + (LAB.lang === 'ar' ? 'on' : '') + '">عربي</button>' +
      '<button data-lang="en" class="' + (LAB.lang === 'en' ? 'on' : '') + '">EN</button>' +
      '</div></div></header>';
  }

  var indexFilter = { q: '', cat: '' };

  function cardHTML(s) {
    var c = LAB.cat(s.cat);
    return '<a class="fact-card" href="#/s' + s.num + '" data-cat="' + (s.cat || '') + '">' +
      '<div class="fc-top"><span class="fc-num">' + (s.num < 10 ? '00' + s.num : (s.num < 100 ? '0' + s.num : s.num)) + '</span>' +
      '<span class="fc-icon" style="color:' + c.color + ';background:' + c.color + '18;border-color:' + c.color + '38">' + (s.icon || c.icon || ICON.spark) + '</span></div>' +
      '<h3>' + LAB.pick(s.title) + '</h3>' +
      '<p>' + LAB.pick(s.card) + '</p>' +
      '<span class="go"><span class="dot" style="background:' + c.color + '"></span>' + LAB.pick(c) + ' ' + ICON.next + '</span></a>';
  }

  function applyFilter() {
    var q = (indexFilter.q || '').trim().toLowerCase();
    var cat = indexFilter.cat || '';
    var shown = 0;
    var cards = app.querySelectorAll('.fact-card');
    for (var i = 0; i < cards.length; i++) {
      var e = cards[i];
      var okCat = !cat || e.getAttribute('data-cat') === cat;
      var okQ = !q || (e.getAttribute('data-search') || '').indexOf(q) >= 0;
      var vis = okCat && okQ;
      e.style.display = vis ? '' : 'none';
      if (vis) shown++;
    }
    var counter = document.getElementById('idxCount');
    if (counter) counter.textContent = shown + ' / ' + LAB.stations.length;
    var empty = document.getElementById('idxEmpty');
    if (empty) empty.style.display = shown ? 'none' : '';
  }

  function homeHTML() {
    var list = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; });
    var cards = list.map(function (s) {
      var html = cardHTML(s);
      var search = (LAB.pick(s.title) + ' ' + LAB.pick(s.card) + ' ' + (s.title.en || '') + ' ' + (s.card.en || '') + ' ' +
        (s.mitre || '') + ' ' + (s.source && s.source.label || '')).toLowerCase();
      return html.replace('<a class="fact-card"', '<a data-search="' + search.replace(/"/g, '&quot;') + '" class="fact-card"');
    }).join('');

    var chips = '<button class="chip' + (indexFilter.cat ? '' : ' on') + '" data-cat="">' + LAB.t('الكل', 'All') + '</button>' +
      LAB.CATS.map(function (c) {
        return '<button class="chip' + (indexFilter.cat === c.id ? ' on' : '') + '" data-cat="' + c.id + '" style="--c:' + c.color + '">' + LAB.pick(c) + '</button>';
      }).join('');

    return '<main class="wrap">' +
      '<section class="hero">' +
      '<span class="kicker">' + LAB.t('١٠٠ محطة · هجوم ودفاع', '100 STATIONS · ATTACK & DEFENCE') + '</span>' +
      '<h1>' + LAB.t('مئة هجمة… <em>وكل واحدة ودفاعها</em>', 'A hundred attacks… <em>and the control that stops each</em>') + '</h1>' +
      '<p class="lead">' + LAB.t(
        'كل محطة هدف وهمي صغير جوّه الصفحة: تشنّ الهجوم عليه وتشوفه بينجح، وتقرأ الطلب اللي خرج والسطر اللي اتكتب في السجل والحالة اللي اتغيّرت. بعدها تفعّل الدفاع وتشغّل نفس الهجوم، فيفشل — وتشوف الضابط اللي منعه بالاسم.',
        'Every station holds a small dummy target inside this page: you run the attack, watch it work, and read the request that left, the log line it wrote and the state it changed. Then you switch the defence on and run the same attack again: it fails, and the control that stopped it is named.') + '</p>' +
      '<p class="note">' + LAB.t(
        'لا يوجد اتصال بالشبكة ولا نظام حقيقي: كل الأهداف وهمية وكل النتائج نصّية تُبنى في المتصفح. الملف واحد ويعمل أوفلاين، والغرض تعليمي دفاعي — كل محطة تنتهي بالضابط الذي يمنعها.',
        'No network connection and no real system: every target is a dummy and every result is text built in the browser. One offline file, teaching only, and every station ends with the control that prevents it.') + '</p>' +
      '<div class="stats">' +
      '<div class="stat"><b>' + LAB.stations.length + '</b><span>' + LAB.t('محطة تفاعلية', 'interactive stations') + '</span></div>' +
      '<div class="stat"><b>' + LAB.CATS.length + '</b><span>' + LAB.t('مجالات', 'domains') + '</span></div>' +
      '<div class="stat"><b>0</b><span>' + LAB.t('طلبات شبكة', 'network calls') + '</span></div>' +
      '<div class="stat"><b>2</b><span>' + LAB.t('لغة · عربي وإنجليزي', 'languages · AR & EN') + '</span></div>' +
      '</div>' +
      '</section>' +
      '<section class="idxbar">' +
      '<input id="idxSearch" class="search" type="search" placeholder="' + LAB.t('ابحث في المحطات… (SQL، MFA، ransomware، CVSS)', 'Search stations… (SQL, MFA, ransomware, CVSS)') + '" value="' + (indexFilter.q || '').replace(/"/g, '&quot;') + '">' +
      '<div class="chips">' + chips + '</div>' +
      '<div class="idxcount" id="idxCount">' + LAB.stations.length + ' / ' + LAB.stations.length + '</div>' +
      '</section>' +
      '<section class="grid">' + cards + '</section>' +
      '<p class="idxempty" id="idxEmpty" style="display:none">' + LAB.t('مفيش محطة بالاسم ده. جرّب كلمة تانية.', 'No station matches that. Try another word.') + '</p>' +
      '<footer class="footer"><div class="cols"><span><b>' + LAB.t('مختبر الأمن السيبراني', 'Cybersecurity Lab') + '</b> — ' +
      LAB.t('أداة تدريب دفاعية، مش بديل عن مختبر حقيقي.', 'a defensive training tool, not a substitute for a real lab.') + '</span>' +
      '<span>' + LAB.t('المراجع في SOURCES.md · كل الأهداف وهمية', 'references in SOURCES.md · all targets are dummies') + '</span></div></footer>' +
      '</main>';
  }

  function bindIndex() {
    var input = document.getElementById('idxSearch');
    if (input) {
      input.addEventListener('input', function () { indexFilter.q = input.value; applyFilter(); });
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') { input.value = ''; indexFilter.q = ''; applyFilter(); }
      });
    }
    app.querySelectorAll('.chip').forEach(function (b) {
      b.addEventListener('click', function () {
        indexFilter.cat = b.getAttribute('data-cat');
        app.querySelectorAll('.chip').forEach(function (x) { x.classList.remove('on'); });
        b.classList.add('on');
        applyFilter();
      });
    });
    applyFilter();
  }

  function byNum(n) {
    for (var i = 0; i < LAB.stations.length; i++) if (LAB.stations[i].num === n) return LAB.stations[i];
    return null;
  }

  /* ---------------- صفحة المحطة ---------------- */
  function stationHTML(num) {
    var s = byNum(num);
    if (!s) return '';
    var total = LAB.stations.length;
    var c = LAB.cat(s.cat);
    var rail = LAB.stations.slice().sort(function (a, b) { return a.num - b.num; }).map(function (x) {
      return '<a href="#/s' + x.num + '" class="' + (x.num === num ? 'on' : '') + '" title="' + LAB.pick(x.title) + '">' + x.num + '</a>';
    }).join('');

    return '<div class="wrap"><nav class="rail">' + rail + '</nav></div>' +
      '<main class="wrap station">' +
      '<div class="eyebrow"><span>' + LAB.t('المحطة', 'STATION') + ' ' + num + ' / ' + total + '</span>' +
      '<span class="pill" style="background:' + c.color + '18;border-color:' + c.color + '55;color:' + c.color + '">' + LAB.pick(c) + '</span>' +
      (s.mitre ? '<span class="pill att">' + s.mitre + '</span>' : '') +
      '<span>' + LAB.pick(s.subtitle || { ar: '', en: '' }) + '</span></div>' +
      '<h1>' + LAB.pick(s.title) + '</h1>' +
      '<p class="fact">' + LAB.pick(s.fact) + '</p>' +
      '<div class="station-grid">' +
      '<section class="card stage-card" id="arenaCard"></section>' +
      '<aside class="sidecol">' +
      '<div class="card sidecard"><h2>' + LAB.t('الهدف', 'THE TARGET') + '</h2>' +
      '<div class="tname">' + LAB.pick(s.target.name) + '</div>' +
      '<div class="turl">' + (s.target.url || '') + '</div>' +
      (s.target.stack ? '<p class="tmeta"><b>' + LAB.t('النظام', 'stack') + '</b> ' + LAB.pick(s.target.stack) + '</p>' : '') +
      (s.target.holds ? '<p class="tmeta"><b>' + LAB.t('اللي جوّاه', 'what it holds') + '</b> ' + LAB.pick(s.target.holds) + '</p>' : '') +
      '</div>' +
      '<div class="card sidecard ctlcard" id="ctlCard"><h2>' + LAB.t('الدفاع', 'THE CONTROL') + '</h2>' +
      '<div class="tname">' + LAB.pick(s.control.name) + '</div>' +
      (s.control.layer ? '<div class="turl">' + LAB.pick(s.control.layer) + '</div>' : '') +
      '<p class="tmeta">' + LAB.pick(s.control.how) + '</p>' +
      '<div class="cc-state">' + LAB.t('مقفول الآن', 'currently OFF') + '</div>' +
      '</div>' +
      '<div class="card sidecard"><h2>' + LAB.t('جرّب', 'TRY THIS') + '</h2>' +
      '<p class="tmeta">' + LAB.pick(s.tryThis || { ar: '', en: '' }) + '</p>' +
      '</div>' +
      '</aside>' +
      '</div>' +
      '<div class="takeaway"><div class="tk">' + ICON.shield + '</div><div class="tx">' + LAB.pick(s.takeaway) + '</div></div>' +
      '<div class="station-foot">' +
      '<span>' + LAB.t('المصدر', 'Source') + ': <a href="' + s.source.url + '" target="_blank" rel="noopener">' + s.source.label + '</a></span>' +
      '<span>' + LAB.t('محاكاة نصية مبسّطة · مفيش أي أمر حقيقي', 'a simplified textual simulation · nothing real is executed') + '</span>' +
      '</div>' +
      '<div class="navrow">' +
      '<button class="navbtn" id="prevBtn"' + (num <= 1 ? ' disabled' : '') + '>' + ICON.back + LAB.t('السابقة', 'Previous') + '</button>' +
      '<button class="navbtn" id="allBtn">' + ICON.grid + LAB.t('كل المحطات', 'All stations') + '</button>' +
      '<button class="navbtn" id="nextBtn"' + (num >= total ? ' disabled' : '') + '>' + LAB.t('التالية', 'Next') + ICON.next + '</button>' +
      '</div></main>';
  }

  function initStation(num) {
    var s = byNum(num);
    var host = document.getElementById('arenaCard');
    if (!s || !host) return;
    try {
      buildArena(host, s);
    } catch (err) {
      console.error('station init failed', err);
      host.innerHTML = '<div style="padding:32px;color:#ef6472;font-size:14px">' +
        LAB.t('المحطة لم تُحمّل. افتح الـ console.', 'Station failed to load. Check the console.') + '</div>';
    }
  }

  function render() {
    stopAll();
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    var num = m ? Number(m[1]) : 0;
    document.documentElement.lang = LAB.lang;
    document.documentElement.dir = LAB.lang === 'ar' ? 'rtl' : 'ltr';
    app.innerHTML = headerHTML() + (num ? stationHTML(num) : homeHTML());

    app.querySelectorAll('.langswitch button').forEach(function (b) {
      b.addEventListener('click', function () {
        var l = b.getAttribute('data-lang');
        if (l === LAB.lang) return;
        LAB.lang = l;
        try { localStorage.setItem(LS_LANG, l); } catch (e) {}
        render();
      });
    });

    if (num) {
      var s = byNum(num);
      document.title = (s ? LAB.pick(s.title) : '') + ' · ' + LAB.t('مختبر الأمن السيبراني', 'Cybersecurity Lab');
      initStation(num);
      var railEl = app.querySelector('.rail');
      var onEl = app.querySelector('.rail a.on');
      if (railEl && onEl) { try { onEl.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (e) {} }
      var prev = document.getElementById('prevBtn');
      var next = document.getElementById('nextBtn');
      var all = document.getElementById('allBtn');
      if (prev) prev.addEventListener('click', function () { location.hash = '#/s' + (num - 1); });
      if (next) next.addEventListener('click', function () { location.hash = '#/s' + (num + 1); });
      if (all) all.addEventListener('click', function () { location.hash = '#/'; });
    } else {
      document.title = LAB.t('مختبر الأمن السيبراني', 'Cybersecurity Lab');
      bindIndex();
    }
    window.scrollTo(0, 0);
  }

  window.addEventListener('hashchange', render);

  // أسهم الكيبورد للتنقل بين المحطات (تُتجاهل داخل حقول الإدخال).
  window.addEventListener('keydown', function (e) {
    var m = /^#\/s(\d+)$/.exec(location.hash || '');
    if (!m) return;
    if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
    var n = Number(m[1]);
    if (e.key === 'ArrowRight' && n < LAB.stations.length) location.hash = '#/s' + (n + 1);
    if (e.key === 'ArrowLeft' && n > 1) location.hash = '#/s' + (n - 1);
  });

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', render);
  else render();
})();

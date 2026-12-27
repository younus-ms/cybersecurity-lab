// المحطة 44 — حذف نسخ الظل: إزالة طريق الرجوع قبل التشفير.
// الفكرة: الفدية بتحذف نسخ الظل (Volume Shadow Copies) الأول، فما يبقاش فيه استرجاع محلي.
// الدفاع: حماية النسخ على مستوى النظام، صلاحية الحذف لخدمة النسخ فقط، ونسخة غير قابلة للتغيير.
SEC.define({
  num: 44, cat: 'malware', icon: SEC.ICON.malware,
  title: { ar: 'حذف نسخ الظل: بيمسح طريق الرجوع الأول', en: 'Shadow copies deleted: the way back goes first' },
  subtitle: { ar: 'vssadmin delete shadows /all', en: 'vssadmin delete shadows /all' },
  card: {
    ar: 'قبل التشفير، الفدية بتحذف نسخ الظل بنفس صلاحية الحساب اللي دخلت بيه. بعدها مفيش استرجاع محلي — والنسخة الاحتياطية هي الأمل الوحيد.',
    en: 'Before encrypting, ransomware deletes the shadow copies with the same privileges it entered with. Local recovery is then gone, and the backup is the only hope.'
  },
  fact: {
    ar: 'نسخ الظل (VSS) هي اللي بتخلي «استعادة الملفات لنسخة سابقة» ممكنة. الأمر <code>vssadmin delete shadows /all /quiet</code> بيمسحها كلها في ثانية، وكتير من عائلات الفدية بتنفّذه كأول خطوة بعد التصعيد. الدفاع: تقييد الحذف على خدمة النسخ فقط، وحماية VSS على مستوى النظام، ونسخة خارجية غير قابلة للتغيير.',
    en: 'Volume Shadow Copies are what make "restore a previous version" possible. <code>vssadmin delete shadows /all /quiet</code> removes them all in a second, and many ransomware families run it as their first step after escalation. The defence: restrict deletion to the backup service, protect VSS at system level, and keep an immutable offsite copy.'
  },
  tryThis: {
    ar: 'شغّل الأمر وشوف النسخ بتختفي والحالة بتتغيّر. بعدها فعّل الدفاع: الحذف مرفوض لغير خدمة النسخ، والنسخة الخارجية موجودة.',
    en: 'Run the command and watch the copies disappear and the state change. Then switch the defence on: deletion is refused except for the backup service, and the offsite copy exists.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> النسخ الاحتياطي اللي على نفس الشبكة بنفس الصلاحية مش نسخة احتياطية. <b>نسخة غير قابلة للتغيير</b> بحساب منفصل، و<b>حذف الظل مقفول</b>، و<b>تنبيه</b> على أي محاولة حذف.',
    en: '<b>Takeaway:</b> a backup on the same network with the same privileges is not a backup. An <b>immutable copy</b> under a separate account, <b>shadow deletion locked</b>, and an <b>alert</b> on any deletion attempt.'
  },
  source: { label: 'MITRE ATT&CK T1490 — Inhibit System Recovery', url: 'https://attack.mitre.org/techniques/T1490/' },
  mitre: 'T1490',
  target: {
    name: { ar: 'سيرفر الملفات — نسخ الظل', en: 'File server — shadow copies' },
    url: 'smb://files01.med.example',
    stack: { ar: 'VSS مفعّل، والحساب الإداري يقدر يحذفه', en: 'VSS enabled, the admin account can delete it' },
    holds: { ar: 'نسخ سابقة لملفات المرضى (طريق الرجوع المحلي)', en: 'previous versions of patient files (the local way back)' }
  },
  control: {
    name: { ar: 'حذف مقفول + نسخة غير قابلة للتغيير', en: 'Deletion locked + immutable copy' },
    layer: { ar: 'طبقة النسخ', en: 'the backup layer' },
    how: {
      ar: 'صلاحية حذف الظل بقت لخدمة النسخ فقط (وليس للمسؤولين التفاعليين)، وVSS محمي على مستوى النظام، والنسخة الاحتياطية في حساب منفصل بـobject lock لمدة 30 يوم، وأي محاولة حذف بتبعت تنبيهًا.',
      en: 'Shadow deletion is limited to the backup service rather than interactive admins, VSS is protected at system level, the backup sits in a separate account under a 30-day object lock, and any deletion attempt raises an alert.'
    }
  },
  payload: {
    label: { ar: 'الأمر', en: 'the command' },
    value: 'vssadmin delete shadows /all /quiet',
    presets: [
      { label: { ar: 'حذف الكل', en: 'delete all' }, value: 'vssadmin delete shadows /all /quiet' },
      { label: { ar: 'تعطيل الاسترجاع', en: 'disable recovery' }, value: 'wbadmin delete catalog -quiet' },
      { label: { ar: 'عرض النسخ', en: 'list copies' }, value: 'vssadmin list shadows' }
    ]
  },
  metrics: [
    { key: 'copies', label: { ar: 'نسخ متبقية', en: 'copies left' } },
    { key: 'restore', label: { ar: 'استرجاع محلي', en: 'local restore' } },
    { key: 'code', label: { ar: 'النتيجة', en: 'result' } }
  ],
  run: function (p) {
    var cmd = (p.payload || '').trim();
    var del = /delete/i.test(cmd);
    var lines = [], verdict, state = [], metrics;

    lines.push({ k: 'req', t: 'PS> ' + cmd + '   (as CORP\\m.salem, local admin on files01)' });

    if (!p.defended) {
      if (del) {
        lines.push({ k: 'log', t: 'vssadmin  Successfully deleted shadow copy set {5b3f2a1c-…} (12 copies)' });
        lines.push({ k: 'res', t: 'vssadmin  Successfully deleted 12 shadow copies' });
        lines.push({ k: 'log', t: 'wmi     SystemRestore disabled  ·  event 524 (VSS deletion) written, no alert' });
        lines.push({ k: 'note', t: { ar: 'الحذف استغرق ثانية واحدة، وبنفس صلاحية الحساب اللي اتنقل بيه. بعد كده «استعادة نسخة سابقة» مش موجودة.', en: 'The deletion took a second with the same account used to move in. After that, "restore a previous version" no longer exists.' } });
        verdict = { ok: true, text: { ar: '12 نسخة ظل اتحذفت: مفيش استرجاع محلي.', en: 'Twelve shadow copies deleted: no local restore.' } };
        state = [
          { k: 'copies_before', v: '12' },
          { k: 'copies_after', v: '0' },
          { k: 'event', v: '524 (VSS deletion) — logged, not alerted' },
          { k: 'local_restore', v: 'impossible' },
          { k: 'remaining_hope', v: 'the backup server (same network)' }
        ];
        metrics = { copies: '0', restore: '✘', code: 'ok' };
      } else {
        lines.push({ k: 'res', t: 'Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1  (12 copies)' });
        verdict = { ok: false, text: { ar: 'الأمر ده بس بيعرض: مفيش حذف.', en: 'This command only lists: nothing deleted.' } };
        state = [{ k: 'copies', v: '12' }];
        metrics = { copies: '12', restore: '✔', code: 'ok' };
      }
    } else {
      lines.push({ k: 'log', t: 'acl     vssadmin delete: only NT SERVICE\\VSS + the backup service account' });
      lines.push({ k: 'log', t: 'policy  SystemRestore protected · interactive admins cannot delete shadow copies' });
      if (del) {
        lines.push({ k: 'res', t: 'Access is denied.  (the command runs, the deletion does not)' });
        lines.push({ k: 'log', t: 'siem    rule 7201: shadow copy deletion attempt by an interactive admin → alert + isolate' });
        lines.push({ k: 'note', t: { ar: 'الحساب اللي دخل بيه مش قادر يحذف. النسخ فضلت، والنسخة الخارجية موجودة كطبقة تانية.', en: 'The account it entered with cannot delete. The copies remain, and the offsite copy is a second layer.' } });
        verdict = { ok: false, text: { ar: 'الحذف مرفوض: النسخ باقية والاسترجاع المحلي شغّال.', en: 'Deletion refused: copies remain and local restore still works.' } };
        state = [
          { k: 'copies', v: '12 (unchanged)' },
          { k: 'deletion_right', v: 'backup service only' },
          { k: 'immutable_copy', v: '30-day object lock, separate account' },
          { k: 'alert', v: 'rule 7201 fired' }
        ];
        metrics = { copies: '12', restore: '✔', code: 'denied' };
      } else {
        lines.push({ k: 'res', t: '12 copies listed' });
        verdict = { ok: false, text: { ar: 'عرض عادي: مفيش حذف.', en: 'A normal listing: nothing deleted.' } };
        state = [{ k: 'copies', v: '12' }];
        metrics = { copies: '12', restore: '✔', code: 'ok' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

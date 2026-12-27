// المحطة 16 — رفع ملف: صورة الحساب بتبقى صفحة بتنفّذ أوامر.
// الفكرة: الملف بيتخزن باسمه الأصلي جوه مجلد بيخدمه خادم الويب، فالملف بيتنفّذ.
// الدفاع: قائمة امتدادات مسموحة + فحص المحتوى + إعادة ترميز الصورة + التخزين برّه جذر الويب.
SEC.define({
  num: 16, cat: 'web', icon: SEC.ICON.web,
  title: { ar: 'رفع ملف: صورة الحساب بتبقى صدفة', en: 'File upload: the profile picture becomes a shell' },
  subtitle: { ar: 'الامتداد هو كل الحكاية', en: 'the extension is the whole story' },
  card: {
    ar: 'خانة الصورة بتقبل أي ملف وبتخزّنه باسمه في مجلد بيتنفّذ فيه PHP. ارفع ملفًا باسم avatar.php، وبعدها افتحه من المتصفح بأمر في الرابط.',
    en: 'The avatar box accepts any file and stores it under its own name in a folder where PHP runs. Upload avatar.php, then open it with a command in the URL.'
  },
  fact: {
    ar: 'الخادم بيفتكر إنه بيستقبل صورة، لكنه بيحفظ الملف زي ما هو. لو الامتداد <code>.php</code> والمجلد جوه جذر الموقع، فطلب الملف بينفّذه بدل ما يرجّعه. الفحص بالامتداد وحده ما بيكفيش: <code>.phtml</code> و<code>.php5</code> و<code>.jpg.php</code> كلها بتشتغل.',
    en: 'The server believes it is receiving an image, but it saves the file as-is. If the extension is <code>.php</code> and the folder sits under the web root, requesting the file executes it instead of returning it. Extension checks alone are not enough: <code>.phtml</code>, <code>.php5</code> and <code>.jpg.php</code> all work.'
  },
  tryThis: {
    ar: 'ارفع الملف بالأمر، وبعدها شغّل الحمولة التانية اللي بتفتحه مع <code>?c=id</code>. بعدها فعّل الدفاع: المحتوى بيتفحص كصورة حقيقية، والملف بيتخزّن بره جذر الويب باسم عشوائي.',
    en: 'Upload the file, then run the second payload that requests it with <code>?c=id</code>. Then switch the defence on: the content is verified as a real image, and the file is stored outside the web root under a random name.'
  },
  takeaway: {
    ar: '<b>الخلاصة:</b> ثلاث طبقات: <b>قائمة امتدادات مسموحة</b>، ثم <b>إعادة ترميز</b> الملف كصورة (بتمسح أي كود)، ثم <b>تخزين برّه جذر الويب</b> باسم عشوائي بدون صلاحية تنفيذ.',
    en: '<b>Takeaway:</b> three layers: an <b>extension allowlist</b>, then <b>re-encoding</b> the file as an image (which strips any code), then <b>storage outside the web root</b> under a random name with no execute permission.'
  },
  source: { label: 'OWASP Cheat Sheet — File Upload', url: 'https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html' },
  mitre: 'T1505.003',
  target: {
    name: { ar: 'متجر نور — صورة الحساب', en: 'Noor Shop — profile picture' },
    url: 'https://shop.example/profile/avatar',
    stack: { ar: 'PHP 8.3، التخزين في /var/www/uploads بامتداد المستخدم', en: 'PHP 8.3, storing into /var/www/uploads with the user\'s extension' },
    holds: { ar: 'مجلد قابل للتنفيذ على نفس خادم التطبيق', en: 'an executable folder on the application server itself' }
  },
  control: {
    name: { ar: 'امتداد مسموح + إعادة ترميز + تخزين خارج جذر الويب', en: 'Allowed extension + re-encode + storage outside the web root' },
    layer: { ar: 'طبقة الملفات', en: 'the file layer' },
    how: {
      ar: 'بيتقبل jpg/png فقط، والمحتوى بيتفحص ببصمة الملف (magic bytes) وبيتعاد ترميزه بمكتبة صور — أي كود مش صورة بيتمسح. التخزين في مجلد برّه جذر الويب باسم عشوائي، والتقديم بيتم عبر سكربت بيحدد النوع.',
      en: 'Only jpg/png are accepted, the content is checked by magic bytes and re-encoded through an image library, which strips anything that is not an image. Storage is outside the web root under a random name, served through a script that sets the type.'
    }
  },
  payload: {
    label: { ar: 'اسم الملف المرفوع', en: 'the uploaded filename' },
    value: 'avatar.php',
    presets: [
      { label: { ar: 'php مباشر', en: 'plain php' }, value: 'avatar.php' },
      { label: { ar: 'امتداد مزدوج', en: 'double extension' }, value: 'avatar.jpg.php' },
      { label: { ar: 'phtml', en: 'phtml' }, value: 'avatar.phtml' },
      { label: { ar: 'صورة سليمة', en: 'a real image' }, value: 'avatar.png' }
    ]
  },
  choice: {
    label: { ar: 'الخطوة', en: 'the step' },
    options: [
      { label: { ar: 'ارفع الملف', en: 'upload the file' }, value: 'upload' },
      { label: { ar: 'افتح الملف المرفوع', en: 'request the uploaded file' }, value: 'request' }
    ]
  },
  metrics: [
    { key: 'stored', label: { ar: 'مكان التخزين', en: 'stored at' } },
    { key: 'exec', label: { ar: 'تنفيذ', en: 'executed' } },
    { key: 'code', label: { ar: 'كود الرد', en: 'response code' } }
  ],
  run: function (p) {
    var name = (p.payload || 'avatar.php').trim();
    var step = p.choice || 'upload';
    var risky = /\.(php|phtml|php5|php7|pht|phar)(\.|$)/i.test(name) || /\.jpg\.php$/i.test(name);
    var lines = [], verdict, state = [], metrics;

    if (step === 'upload') {
      lines.push({ k: 'req', t: 'POST /profile/avatar  Content-Type: multipart/form-data' });
      lines.push({ k: 'req', t: 'filename="' + name + '"  bytes=42' });
      if (!p.defended) {
        lines.push({ k: 'log', t: 'upload  mime=image/png (from the request header, not checked)' });
        lines.push({ k: 'log', t: 'fs.write  /var/www/uploads/' + name + '  mode=0644' });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"avatar":"/uploads/' + name + '"}' });
        lines.push({ k: 'note', t: { ar: 'الملف اتخزن باسمه بالحرف جوه مجلد بيخدمه خادم الويب — الخطوة الجاية هي طلبه.', en: 'The file was stored under its exact name inside a folder the web server serves. The next step is to request it.' } });
        verdict = { ok: risky, text: risky
          ? { ar: 'الملف القابل للتنفيذ اتحفظ في مجلد الويب. غيّر الخطوة لـ«افتح الملف» وشوف.', en: 'The executable file is saved in the web folder. Switch the step to "request the file" and watch.' }
          : { ar: 'صورة عادية اتحفظت. غيّر الاسم لامتداد قابل للتنفيذ.', en: 'An ordinary image was saved. Change the name to an executable extension.' } };
        state = [
          { k: 'path', v: '/var/www/uploads/' + name },
          { k: 'extension', v: name.split('.').pop() },
          { k: 'handler', v: risky ? 'PHP-FPM (executes)' : 'static (served)' },
          { k: 'permissions', v: '0644, owned by www-data' }
        ];
        metrics = { stored: '/uploads/' + name, exec: risky ? 'ممكن' : 'لا', code: '200' };
      } else {
        var ok = /\.(png|jpe?g)$/i.test(name);
        lines.push({ k: 'log', t: 'upload  ext_allow=[png,jpg,jpeg]  magic=89 50 4E 47 0D 0A 1A 0A (PNG)' });
        if (ok) {
          lines.push({ k: 'log', t: 'image  re-encoded through libvips → /srv/media/9f3ac1.png (no script content survives)' });
          lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  ·  {"avatar":"/media/9f3ac1.png"}' });
          verdict = { ok: false, text: { ar: 'صورة سليمة: اتعاد ترميزها واتخزنت بره جذر الويب باسم عشوائي.', en: 'A real image: re-encoded and stored outside the web root under a random name.' } };
          state = [
            { k: 'extension_check', v: 'png ✓' },
            { k: 'magic_bytes', v: 'PNG ✓' },
            { k: 'stored', v: '/srv/media/9f3ac1.png (not web-served directly)' },
            { k: 'executable', v: 'no' }
          ];
          metrics = { stored: '/media/9f3ac1.png', exec: 'لا', code: '200' };
        } else {
          lines.push({ k: 'res', t: 'HTTP/1.1 400 Bad Request  ·  {"error":"unsupported_file_type"}' });
          lines.push({ k: 'log', t: 'upload.warn rejected filename="' + name + '" reason=extension+magic' });
          lines.push({ k: 'note', t: { ar: 'الاسم والامتداد اترفضوا قبل الحفظ، وحتى لو عدّى، إعادة الترميز بتمسح أي محتوى مش صورة.', en: 'The name and extension were refused before saving, and even if they passed, re-encoding strips anything that is not an image.' } });
          verdict = { ok: false, text: { ar: 'الملف اترفض: امتداد غير مسموح ومحتواه مش صورة.', en: 'The file was refused: extension not allowed and content is not an image.' } };
          state = [
            { k: 'extension_check', v: 'php ✗' },
            { k: 'magic_bytes', v: 'not an image ✗' },
            { k: 'stored', v: 'nothing written' },
            { k: 'response', v: '400 unsupported_file_type' }
          ];
          metrics = { stored: '—', exec: 'لا', code: '400' };
        }
      }
    } else {
      lines.push({ k: 'req', t: 'GET /uploads/' + name + '?c=id  Host: shop.example' });
      if (!p.defended && risky) {
        lines.push({ k: 'log', t: 'php-fpm  executing /var/www/uploads/' + name });
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK' });
        lines.push({ k: 'res', t: 'uid=33(www-data) gid=33(www-data) groups=33(www-data)' });
        lines.push({ k: 'log', t: 'proc  sh -c id → exit 0' });
        lines.push({ k: 'note', t: { ar: 'ملف واحد اترفع = تنفيذ أوامر دائم. أسهل باب خلفي في الويب.', en: 'One uploaded file equals permanent command execution: the easiest back door on the web.' } });
        verdict = { ok: true, text: { ar: 'الملف اتنفّذ كسكربت: أوامر بصلاحية www-data من المتصفح.', en: 'The file executed as a script: commands as www-data from the browser.' } };
        state = [
          { k: 'requested', v: '/uploads/' + name + '?c=id' },
          { k: 'handled_by', v: 'PHP-FPM' },
          { k: 'output', v: 'uid=33(www-data)' },
          { k: 'persistence', v: 'file stays until deleted' }
        ];
        metrics = { stored: '/uploads/' + name, exec: '✔', code: '200' };
      } else if (!p.defended) {
        lines.push({ k: 'res', t: 'HTTP/1.1 200 OK  Content-Type: image/png  (served as a static file)' });
        verdict = { ok: false, text: { ar: 'صورة: بتتقدم كملف ثابت، مفيش تنفيذ. جرّب امتداد php.', en: 'An image: served as a static file, no execution. Try a php extension.' } };
        state = [{ k: 'handled_by', v: 'static' }];
        metrics = { stored: '/uploads/' + name, exec: 'لا', code: '200' };
      } else {
        lines.push({ k: 'res', t: 'HTTP/1.1 404 Not Found' });
        lines.push({ k: 'log', t: 'web  /uploads/ is not a served path; media served only via /media/<random>.<ext>' });
        verdict = { ok: false, text: { ar: 'المسار مش موجود أصلًا: مفيش مجلد قابل للتنفيذ في جذر الويب.', en: 'The path does not exist: there is no executable folder under the web root.' } };
        state = [
          { k: 'web_root', v: '/var/www/public (only index.php)' },
          { k: 'uploads', v: '/srv/media (outside web root)' },
          { k: 'response', v: '404' }
        ];
        metrics = { stored: '—', exec: 'لا', code: '404' };
      }
    }
    return { lines: lines, verdict: verdict, state: state, metrics: metrics };
  }
});

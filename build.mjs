// سكربت البناء: يقرأ الملفات المفكّكة (template + styles + core + المحطات)
// ويدمجها في ملف HTML واحد مستقل تمامًا. لا مكتبات، لا شبكة، لا خطوات معقدة:
//   node build.mjs  →  Cybersecurity-Lab.html
// السبب: التطبيق لازم يفتح بالدبل كليك من فلاشة، بدون سيرفر وبدون إنترنت،
// وكل هدف فيه وهمي — مفيش أي طلب شبكة ولا أمر حقيقي في أي محطة.
import fs from 'node:fs';
import path from 'node:path';
const root = path.dirname(new URL(import.meta.url).pathname);
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

// المحطات: كل ملف بالشكل stations/station-NNN-*.js محطة واحدة.
// الترتيب أبجدي حتى تبقى الأرقام (001..100) متسلسلة كما تظهر في الشريط العلوي.
const stationDir = path.join(root, 'stations');
const stationFiles = fs.readdirSync(stationDir)
  .filter(f => /^station-\d+.*\.js$/.test(f))
  .sort();


// حارس أمان قبل الدمج: أي «</script» غير مهرّب جوه نص محطة بيقفل وسم السكربت
// في المتصفح، وباقي الكود يتحوّل نصًا في الصفحة. البناء بيقف هنا بدل ما يخرج ملف مكسور.
const rawStations = stationFiles.map(f => read(path.join('stations', f)));
const offenders = stationFiles.filter((f, i) => /<\/script/i.test(rawStations[i]));
if (/<\/script/i.test(read('core.js')) || offenders.length) {
  console.error('رفض البناء: </script> غير مهرّب في:', offenders.join(', ') || 'core.js');
  process.exit(1);
}

const stations = stationFiles.map(f => `/* ---- ${f} ---- */\n` + read(path.join('stations', f))).join('\n\n');

// الدمج: استبدال العناصر النائبة الثلاثة داخل القالب بمحتوى CSS وJS.
// استخدام دالة بدل نص الاستبدال يمنع تفسير رموز مثل $& داخل الكود.
let html = read('template.html');
html = html.replace('/*{{STYLES}}*/', () => read('styles.css'))
           .replace('/*{{CORE}}*/', () => read('core.js'))
           .replace('/*{{STATIONS}}*/', () => stations);

// الكتابة: ملف واحد نهائي بجانب المصادر، وهو نفس الملف الذي يُرفع على Drive.
fs.writeFileSync(path.join(root, 'Cybersecurity-Lab.html'), html);
console.log('stations:', stationFiles.length, '| built:', (Buffer.byteLength(html) / 1024).toFixed(1) + ' KB');

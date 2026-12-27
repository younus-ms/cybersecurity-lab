# المصادر · Sources

لكل محطة: المصدر الأساسي اللي بيوصف الهجمة أو الضابط، وتصنيف MITRE ATT&CK لو له مقابل، وما تم تبسيطه في المحاكاة.
الروابط كلها عامة. الأرقام في المحطات إما محسوبة من الصيغة المعروضة أو منقولة من المصدر المذكور.

Per station: the source that describes the attack or the control, the MITRE ATT&CK mapping where one exists, and
what the simulation simplifies. All links are public. Numbers are either computed from the formula shown on
screen or taken from the cited source.

---

## 1 — حقن SQL: تدخل من غير باسورد · SQL injection: in without a password

- **OWASP Top 10:2025 — A05 Injection** — https://owasp.org/Top10/2025/A05_2025-Injection/
- **OWASP WSTG — Testing for SQL Injection (WSTG-INPV-05)** — https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
- **MITRE ATT&CK T1190 — Exploit Public-Facing Application** — https://attack.mitre.org/techniques/T1190/
- **الضابط · Control:** استعلام مُعامَل (prepared statement). مرجع: OWASP Query Parameterization Cheat Sheet —
  https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
- **المبسّط · Simplified:** الدخول بيتم على حساب واحد ثابت (admin). الاستعلام المعروض مبسّط لسطر واحد بدل
  استعلام الـORM الحقيقي. التوقيتات في السجل تمثيلية.

## 2 — حقن UNION: تسحب جدول المستخدمين · UNION injection

- **OWASP Top 10:2025 — A05 Injection** — https://owasp.org/Top10/2025/A05_2025-Injection/
- **PortSwigger Web Security Academy — SQL injection UNION attacks** —
  https://portswigger.net/web-security/sql-injection/union-attacks
- **MITRE ATT&CK T1190** — https://attack.mitre.org/techniques/T1190/
- **الضابط · Control:** استعلام مُعامَل + حساب قاعدة بيانات محدود الصلاحيات (least privilege).
  مرجع: OWASP Authorization Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- **المبسّط · Simplified:** عدد الصفوف (1,284) مثال توضيحي. بصمات كلمات السر معروضة كـbcrypt cost 10 للشكل فقط.
  عدد الأعمدة (3) ثابت في المحطة؛ في الواقع بيتحدد بـORDER BY أو برسالة الخطأ.

## 3 — الحقن الأعمى: تسأل صح/غلط بالساعة · Blind injection: true or false with a stopwatch

- **OWASP WSTG — Testing for SQL Injection, «Blind SQL Injection»** —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection
- **MITRE ATT&CK T1190** — https://attack.mitre.org/techniques/T1190/
- **الضابط · Control:** استعلام مُعامَل + حد أقصى لزمن تنفيذ الاستعلام (`max_statement_time` في MariaDB/MySQL 8
  بأسماء مشابهة، `statement_timeout` في PostgreSQL). مرجع PostgreSQL:
  https://www.postgresql.org/docs/current/runtime-config-client.html#GUC-STATEMENT-TIMEOUT
- **المبسّط · Simplified:** الزمن المعروض 5,018 مللي ثانية بينما القياس المرجعي 18 مللي — أرقام تمثيلية.
  «7 طلبات لكل حرف» هو متوسط البحث الثنائي على 95 حرفًا مطبوعًا (log₂95 ≈ 6.6).

## 4 — XSS مخزّن في التقييمات · Stored XSS in reviews

- **OWASP Top 10:2025 — A05 Injection (Cross-site Scripting)** — https://owasp.org/Top10/2025/A05_2025-Injection/
- **OWASP Cheat Sheet — XSS Prevention** — https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1059.007 — Command and Scripting Interpreter: JavaScript** —
  https://attack.mitre.org/techniques/T1059/007/
- **الضابط · Control:** ترميز المخرجات حسب السياق + Content-Security-Policy (`script-src 'self'`).
  مرجع CSP Level 3: https://www.w3.org/TR/CSP3/
- **المبسّط · Simplified:** الكوكي معروض بدون `HttpOnly` عن قصد لتوضيح سرقة الجلسة؛ ده إعداد خاطئ حقيقي شائع.
  عدد الزوار 1 لتمثيل الضحية الأولى. تنفيذ السكربت مش بيحصل فعليًا في الصفحة — الأسطر نصية فقط.

## 5 — XSS منعكس في البحث · Reflected XSS in search

- **OWASP Cheat Sheet — XSS Prevention (attribute context)** —
  https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1059.007** — https://attack.mitre.org/techniques/T1059/007/
- **الضابط · Control:** ترميز حسب السياق: `"` → `&quot;` و`'` → `&#x27;` و`<` → `&lt;` و`>` → `&gt;`
- **المبسّط · Simplified:** عدد الحروف المرمّزة محسوب من الحمولة نفسها. «3 نتائج» نص تمثيلي.

## 6 — XSS في الـ DOM · DOM XSS

- **OWASP Cheat Sheet — DOM based XSS Prevention** —
  https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html
- **W3C — Trusted Types** — https://www.w3.org/TR/trusted-types/
- **MITRE ATT&CK T1059.007** — https://attack.mitre.org/techniques/T1059/007/
- **الضابط · Control:** `textContent` بدل `innerHTML` + سياسة `require-trusted-types-for 'script'`
- **المبسّط · Simplified:** الصفحة لا تنفّذ `alert` فعليًا؛ السطر بيقول إنه اتنفّذ. الجزء بعد `#` مش بيتبعت
  للسيرفر — دي حقيقة بروتوكول HTTP وليست تبسيطًا.

## 7 — CSRF: تحويل بنكي · CSRF on a bank transfer

- **OWASP Cheat Sheet — Cross-Site Request Forgery Prevention** —
  https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1185 — Browser Session Hijacking** — https://attack.mitre.org/techniques/T1185/
- **الضابط · Control:** توكن CSRF مربوط بالجلسة + `SameSite=Lax` على كوكي الجلسة.
  مرجع SameSite: https://web.dev/articles/samesite-cookies-explained
- **المبسّط · Simplified:** الرصيد 18,400 جنيه والمبلغ بيتغيّر بمنزلق؛ الأرقام توضيحية. البنك وهمي.
  في الواقع كتير من البنوك بتطلب تأكيدًا ثانيًا (SCA) — المحطة بتوضح الطبقة الأساسية فقط.

## 8 — JWT بخوارزمية none · JWT with alg=none

- **OWASP Cheat Sheet — JSON Web Token for Java (alg:none, key confusion)** —
  https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html
- **RFC 7519 — JSON Web Token** — https://www.rfc-editor.org/rfc/rfc7519
- **MITRE ATT&CK T1550.001 — Use Alternate Authentication Material: Application Access Token** —
  https://attack.mitre.org/techniques/T1550/001/
- **الضابط · Control:** قائمة خوارزميات مسموحة على السيرفر (`algorithms: ['RS256']`) + فحص `exp` و`aud`
- **المبسّط · Simplified:** التوكن معروض في صورة رأس ومحتوى نصيّين؛ التوقيع غير محسوب فعليًا.

## 9 — IDOR على الفواتير · IDOR on invoices

- **OWASP Top 10:2025 — A01 Broken Access Control** — https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
- **OWASP WSTG — Testing for Insecure Direct Object References (WSTG-ATHZ-04)** —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
- **MITRE ATT&CK T1190** — https://attack.mitre.org/techniques/T1190/
- **الضابط · Control:** تفويض على مستوى الكائن: `WHERE id = ? AND customer_id = ?` + رد 404 بدل 403
- **المبسّط · Simplified:** أسماء العملاء ومبالغ الفواتير وهمية. «100 فاتورة في ~40 ثانية» تقدير لتعداد
  تسلسلي بسرعة طلب واحد كل 0.4 ثانية.

## 10 — تجاوز المسار · Path traversal

- **OWASP Cheat Sheet — Input Validation (file paths)** —
  https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html
- **MITRE ATT&CK T1005 — Data from Local System** — https://attack.mitre.org/techniques/T1005/
- **الضابط · Control:** خريطة معرّف ← اسم ملف + `realpath` مع التأكد أن الناتج تحت المجلد المسموح
- **المبسّط · Simplified:** محتوى `/etc/passwd` معروض بسطرين للشكل؛ الملف الحقيقي أطول.
  حجم الملف 1,842 بايت تمثيلي.

---

## 11 — حقن الأوامر · Command injection

- **OWASP Cheat Sheet — OS Command Injection Defense** —
  https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- **MITRE ATT&CK T1059.004 — Unix Shell** — https://attack.mitre.org/techniques/T1059/004/
- **CWE-78 — OS Command Injection** — https://cwe.mitre.org/data/definitions/78.html
- **الضابط · Control:** <code>execFile</code> بقائمة وسائط (بدون صدفة) + تحقق بنمط IPv4/اسم نطاق.
- **المبسّط · Simplified:** المخرجات مختصرة لسطرين؛ الخادم وهمي. <code>www-data</code> هو المستخدم الشائع لخدمة
  ويب على Debian/Ubuntu — الحقيقة إنه مستخدم بصلاحيات محدودة، وده اللي بيخلي التصعيد خطوة تالية.

## 12 — SSRF إلى ميتاداتا السحابة · SSRF to cloud metadata

- **OWASP Top 10:2021 — A10 Server-Side Request Forgery** —
  https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/
- **MITRE ATT&CK T1552.005 — Cloud Instance Metadata API** — https://attack.mitre.org/techniques/T1552/005/
- **AWS — IMDSv2 (session token required)** — https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html
- **الضابط · Control:** قائمة وجهات مسموحة + منع 169.254.0.0/16 والنطاقات الخاصة + IMDSv2.
- **المبسّط · Simplified:** المفاتيح المعروضة شكلية (AccessKeyId وهمي بطول صحيح). زمن صلاحية التوكن 12 ساعة
  كتقدير شائع للأدوار؛ المدة الحقيقية تُضبط في الدور. عنوان الميتاداتا 169.254.169.254 هو العنوان الحقيقي في AWS.
  ملاحظة: SSRF مش موجود في طبعة 2025 من OWASP Top 10 (اتدمجت فئتها)، فالمصدر هنا طبعة 2021.

## 13 — إزالة تسلسل غير آمن · Insecure deserialization

- **OWASP Cheat Sheet — Deserialization** — https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- **MITRE ATT&CK T1059.006 — Python** — https://attack.mitre.org/techniques/T1059/006/
- **CWE-502 — Deserialization of Untrusted Data** — https://cwe.mitre.org/data/definitions/502.html
- **الضابط · Control:** JSON موقّع بـHMAC‑SHA256 بدل pickle، أو جلسة على السيرفر بمفتاح عشوائي.
- **المبسّط · Simplified:** الحمولة معروضة كنص pickle مقروء (بدل base64 كامل). الجلسة والكوكي وهميان.
  في الواقع pickle protocol 4 مشفّر (opcodes)، والحمولة دي مكافئة له.

## 14 — XXE · XML external entity

- **OWASP Cheat Sheet — XML External Entity Prevention** —
  https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1005 — Data from Local System** — https://attack.mitre.org/techniques/T1005/
- **CWE-611 — Improper Restriction of XML External Entity Reference** — https://cwe.mitre.org/data/definitions/611.html
- **الضابط · Control:** تعطيل DOCTYPE والكيانات الخارجية، و<code>LIBXML_NONET</code>، أو <code>defusedxml</code>.
- **المبسّط · Simplified:** محتوى الملف معروض بسطرين؛ الحجم 1,842 بايت تقديري. طلب الشبكة الداخلي بيمثل نفس الفكرة
  لكن مخرجه مختصر.

## 15 — OAuth وتحويل مفتوح · OAuth open redirect

- **OWASP Cheat Sheet — OAuth 2.0** — https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html
- **MITRE ATT&CK T1528 — Steal Application Access Token** — https://attack.mitre.org/techniques/T1528/
- **RFC 7636 — PKCE** — https://www.rfc-editor.org/rfc/rfc7636
- **RFC 9700 — OAuth 2.0 Security Best Current Practice** — https://www.rfc-editor.org/rfc/rfc9700
- **الضابط · Control:** مطابقة تامة لعنوان مسجّل + PKCE (S256) + معامل state.
- **المبسّط · Simplified:** خادم التفويض والتطبيق وهميان. الكود <code>Nz8xQm…</code> شكلي. «المطابقة بالبداية»
  خطأ حقيقي شائع في تطبيقات OAuth مكتوبة يدويًا.

## 16 — رفع ملف · File upload to web shell

- **OWASP Cheat Sheet — File Upload** — https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- **MITRE ATT&CK T1505.003 — Web Shell** — https://attack.mitre.org/techniques/T1505/003/
- **CWE-434 — Unrestricted Upload of File with Dangerous Type** — https://cwe.mitre.org/data/definitions/434.html
- **الضابط · Control:** امتداد مسموح + فحص magic bytes + إعادة ترميز الصورة + تخزين خارج جذر الويب باسم عشوائي.
- **المبسّط · Simplified:** الملف المرفوع 42 بايت (سكربت سطر واحد). مفيش تنفيذ حقيقي — الأسطر نصية.

## 17 — استعراض مباشر · Forced browsing / broken access control

- **OWASP Top 10:2025 — A01 Broken Access Control** — https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
- **MITRE ATT&CK T1078 — Valid Accounts** — https://attack.mitre.org/techniques/T1078/
- **OWASP WSTG — Testing for Bypassing Authorization Schema (WSTG-ATHZ-02)** —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema
- **الضابط · Control:** middleware <code>requireRole</code> على كل مسار + رفض افتراضي + اختبار آلي بحساب محدود.
- **المبسّط · Simplified:** عدد المستخدمين 1,284 مثال. دور «دعم فني» بيوضح إن المشكلة مش «مدير أو لا» فقط،
  بل غياب الفحص كله.

## 18 — رسائل خطأ مفصّلة · Verbose errors and directory listing

- **OWASP Top 10:2025 — A02 Security Misconfiguration** — https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/
- **MITRE ATT&CK T1592.002 — Gather Victim Host Information: Software** —
  https://attack.mitre.org/techniques/T1592/002/
- **CWE-209 — Generation of Error Message Containing Sensitive Information** —
  https://cwe.mitre.org/data/definitions/209.html
- **الضابط · Control:** رسالة عامة + معرّف متابعة + سجل داخلي، و<code>autoindex off</code>، وإزالة ترويسات النسخ.
- **المبسّط · Simplified:** نص الخطأ مبني على شكل Sequelize/Express الحقيقي، لكن المسارات والأرقام توضيحية.

## 19 — حقن القوالب · Server-side template injection

- **OWASP Cheat Sheet — Injection Prevention (template engines)** —
  https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1059.006 — Python** — https://attack.mitre.org/techniques/T1059/006/
- **CWE-1336 — Improper Neutralization of Special Elements Used in a Template Engine** —
  https://cwe.mitre.org/data/definitions/1336.html
- **الضابط · Control:** قالب ثابت + متغيّر سياق + autoescape، وبيئة مقيّدة لو لازم تعبيرات.
- **المبسّط · Simplified:** <code>{{config}}</code> معروض بشكل مختصر؛ في Flask بيرجّع كائن الإعدادات كاملًا
  بما فيه <code>SECRET_KEY</code> و<code>DB_URI</code>. القيم وهمية.

## 20 — معالجة الاستثناءات · Mishandling of exceptional conditions

- **OWASP Top 10:2025 — A10 Mishandling of Exceptional Conditions** —
  https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/
- **CWE-703 — Improper Check or Handling of Exceptional Conditions** — https://cwe.mitre.org/data/definitions/703.html
- **CWE-391 — Unchecked Error Condition** — https://cwe.mitre.org/data/definitions/391.html
- **الضابط · Control:** معاملة واحدة (commit/rollback) + أنواع أخطاء صريحة + فشل مُغلق + مفتاح idempotency.
- **المبسّط · Simplified:** بوابة الدفع وهمية؛ أزمنة المهلة والتنبيهات توضيحية. مفيش تعامل حقيقي مع أموال.

---

## 21 — القوة الغاشمة · Brute force

- **NIST SP 800-63B-4 — Digital Identity Guidelines** — https://pages.nist.gov/800-63-4/sp800-63b.html
- **MITRE ATT&CK T1110.001 — Password Guessing** — https://attack.mitre.org/techniques/T1110/001/
- **OWASP Cheat Sheet — Authentication** — https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- **الضابط · Control:** حد 10 محاولات/دقيقة لكل IP + قفل 15 دقيقة بعد 5 إخفاقات + MFA.
- **المبسّط · Simplified:** عدد المحاولات (3,847) وحجم قائمة rockyou (14,344,391) أرقام حقيقية معروفة، لكن الزمن
  المعروض تقديري (محاولة/100 مللي ثانية). الحساب وهمي.

## 22 — رش كلمات السر · Password spraying

- **MITRE ATT&CK T1110.003 — Password Spraying** — https://attack.mitre.org/techniques/T1110/003/
- **CISA — More than a Password** — https://www.cisa.gov/mfa
- **الضابط · Control:** قائمة كلمات محظورة + قاعدة SIEM (20 حسابًا فاشلًا في 10 دقائق) + MFA.
- **المبسّط · Simplified:** نسبة النجاح 0.4% تقدير شائع في الرش؛ العدد الفعلي يعتمد على سياسة كلمات السر
  في المؤسسة. الحسابات وهمية.

## 23 — حشو بيانات الاعتماد · Credential stuffing

- **OWASP Cheat Sheet — Credential Stuffing Prevention** —
  https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- **MITRE ATT&CK T1110.004 — Credential Stuffing** — https://attack.mitre.org/techniques/T1110/004/
- **الضابط · Control:** فحص الكلمات المسرّبة بـk-anonymity + MFA + ربط الجهاز + حد لكل ASN.
- **المبسّط · Simplified:** معدل النجاح 0.5% رقم تمثيلي داخل النطاق المنشور (0.1%–2%). القائمة وهمية.

## 24 — تخزين كلمات السر · Password storage

- **OWASP Cheat Sheet — Password Storage** — https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- **RFC 9106 — Argon2** — https://www.rfc-editor.org/rfc/rfc9106
- **MITRE ATT&CK T1110.002 — Password Cracking** — https://attack.mitre.org/techniques/T1110/002/
- **الضابط · Control:** Argon2id بـm=19456 KiB، t=2، p=1 (أو bcrypt بعامل ≥10 بحد 72 بايت).
- **المبسّط · Simplified:** المعدلات (100 GH/s لـMD5، 20 GH/s لـSHA‑256، 25 kH/s لـbcrypt‑10، 2 kH/s
  لـArgon2id) هي أوامر magnitude من قياسات hashcat على كارت واحد، وبتختلف بالعتاد. الزمن محسوب من المعدل
  ومساحة 62^8 لكلمة 8 حروف عشوائية.

## 25 — إرهاق MFA · MFA fatigue

- **CISA — Implementing Phishing-Resistant MFA** —
  https://www.cisa.gov/sites/default/files/2023-10/fact-sheet-implementing-phishing-resistant-mfa-508c.pdf
- **MITRE ATT&CK T1621 — Multi-Factor Authentication Request Generation** — https://attack.mitre.org/techniques/T1621/
- **الضابط · Control:** مطابقة رقم + حد 3 إشعارات/ساعة + تنبيه على الرفض المتكرر.
- **المبسّط · Simplified:** العدد 14 إشعارًا وقت الموافقة مثال واقعي من حوادث منشورة؛ الأرقام والأسماء وهمية.

## 26 — كود TOTP · TOTP replay

- **RFC 6238 — TOTP** — https://www.rfc-editor.org/rfc/rfc6238
- **RFC 4226 — HOTP (نافذة القبول ومنع التكرار)** — https://www.rfc-editor.org/rfc/rfc4226
- **MITRE ATT&CK T1556.006 — Modify Authentication Process: Multi-Factor Authentication** —
  https://attack.mitre.org/techniques/T1556/006/
- **الضابط · Control:** نافذة ±1 خطوة + تسجيل آخر خطوة مستخدمة + حد 5 محاولات.
- **المبسّط · Simplified:** الكود 847291 شكلي؛ الحساب الفعلي لـTOTP مش معروض في المحطة.

## 27 — Pass-the-hash

- **MITRE ATT&CK T1550.002 — Use Alternate Authentication Material: Pass the Hash** —
  https://attack.mitre.org/techniques/T1550/002/
- **Microsoft — Credential Guard** — https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/
- **Microsoft — Protected Users group** — https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group
- **الضابط · Control:** تعطيل NTLM (Kerberos فقط) + Credential Guard + Protected Users + تقسيم طبقي.
- **المبسّط · Simplified:** البصمة المعروضة شكلية (32+32 hex)؛ مفيش تنفيذ أو أوامر حقيقية. أحداث 4624 تمثيلية.

## 28 — Kerberoasting

- **MITRE ATT&CK T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting** —
  https://attack.mitre.org/techniques/T1558/003/
- **Microsoft — group Managed Service Accounts** —
  https://learn.microsoft.com/en-us/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview
- **الضابط · Control:** gMSA (كلمة سر 120 حرفًا يديرها الدومين) + AES256 فقط + قاعدة على 4769 بترميز 0x17.
- **المبسّط · Simplified:** زمن الكسر (11 دقيقة) تقديري بكارت واحد وقائمة كلمات؛ الحساب والبصمة وهميان.

## 29 — تصعيد لينكس عبر SUID

- **MITRE ATT&CK T1548.001 — Setuid and Setgid** — https://attack.mitre.org/techniques/T1548/001/
- **GTFOBins — find** — https://gtfobins.github.io/gtfobins/find/
- **CIS Benchmark — Ubuntu Linux (SUID/SGID review)** — https://www.cisecurity.org/benchmark/ubuntu_linux
- **الضابط · Control:** قائمة SUID صغيرة ومقصودة + منع SUID على أدوات التنفيذ + auditd/AIDE.
- **المبسّط · Simplified:** المسارات والأوامر حقيقية في الشكل، لكن مفيش تنفيذ — كل الأسطر نصية. القائمة
  النموذجية لأدوات SUID الخطرة من GTFOBins.

## 30 — خدمة ويندوز بمسار بدون تنصيص

- **MITRE ATT&CK T1574.009 — Path Interception by Unquoted Path** —
  https://attack.mitre.org/techniques/T1574/009/
- **Microsoft — Service paths and quoting** — https://learn.microsoft.com/en-us/windows/win32/services/
- **CWE-428 — Unquoted Search Path or Element** — https://cwe.mitre.org/data/definitions/428.html
- **الضابط · Control:** تنصيص مسار الخدمة + صلاحيات كتابة مقفولة على مجلدات الخدمة + حساب خدمة محدود.
- **المبسّط · Simplified:** السلسلة والمسار حقيقيان في الشكل؛ مفيش ملفات ولا خدمة حقيقية، والأسطر كلها نصية.

---

## 31 — تسميم ARP · ARP poisoning

- **MITRE ATT&CK T1557.002 — ARP Cache Poisoning** — https://attack.mitre.org/techniques/T1557/002/
- **Cisco — Dynamic ARP Inspection** — https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-6/configuration_guide/sec/b_176_sec_9300_cg/configuring_dynamic_arp_inspection.html
- **الضابط · Control:** ربط IP↔MAC↔منفذ + DAI + تقسيم VLAN + TLS داخلي.
- **المبسّط · Simplified:** الأوامر حقيقية الشكل (arp/ettercap) لكن مفيش تنفيذ. عناوين MAC والجلسات وهمية.

## 32 — تسميم DNS · DNS poisoning

- **MITRE ATT&CK T1557 — Adversary-in-the-Middle** — https://attack.mitre.org/techniques/T1557/
- **RFC 4033 — DNS Security Introduction (DNSSEC)** — https://www.rfc-editor.org/rfc/rfc4033
- **الضابط · Control:** DNSSEC + منفذ مصدر عشوائي + ترميز 0x20 + منع الخروج على 53.
- **المبسّط · Simplified:** العناوين من نطاقات التوثيق (203.0.113.0/24، 198.51.100.0/24). أرقام المعاملة والمنافذ
  توضيحية؛ الهجوم الحقيقي بيعتمد على توقيت.

## 33 — تجريد TLS · TLS stripping

- **OWASP Cheat Sheet — Transport Layer Security** — https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- **RFC 6797 — HSTS** — https://www.rfc-editor.org/rfc/rfc6797
- **MITRE ATT&CK T1557** — https://attack.mitre.org/techniques/T1557/
- **الضابط · Control:** HSTS مع preload + إعادة توجيه 301 + TLS 1.2+ فقط.
- **المبسّط · Simplified:** «بايت مقروءة» رقم تمثيلي؛ مفيش اتصال شبكة حقيقي في المحطة.

## 34 — الشبكة المزيّفة · Evil twin

- **MITRE ATT&CK T1557.004 — Evil Twin** — https://attack.mitre.org/techniques/T1557/004/
- **IEEE 802.1X / EAP-TLS** — https://standards.ieee.org/ieee/802.1X/7345/
- **الضابط · Control:** 802.1X بمصادقة شهادة على الطرفين + WPA3 + تعطيل الاتصال التلقائي.
- **المبسّط · Simplified:** أسماء الشبكات وعناوين BSSID وهمية. صفحة الدخول مش معروضة فعليًا — الوصف نصي.

## 35 — SYN flood

- **MITRE ATT&CK T1498 — Network Denial of Service** — https://attack.mitre.org/techniques/T1498/
- **RFC 4987 — TCP SYN Flooding Attacks and Common Mitigations** — https://www.rfc-editor.org/rfc/rfc4987
- **الضابط · Control:** SYN cookies + حد معدل على الحافة + backlog مناسب.
- **المبسّط · Simplified:** الـbacklog (512) وحجم التدفق أرقام توضيحية. التأثير بيظهر في الأسطر مش في توقّف حقيقي.

## 36 — التضخيم · Amplification DDoS

- **CISA — UDP-Based Amplification Attacks** — https://www.cisa.gov/news-events/alerts/2018/03/06/udp-based-amplification-attacks
- **MITRE ATT&CK T1498.002 — Reflection Amplification** — https://attack.mitre.org/techniques/T1498/002/
- **BCP 38 (RFC 2827) — Network Ingress Filtering** — https://www.rfc-editor.org/rfc/rfc2827
- **الضابط · Control:** إغلاق الخدمات المكشوفة + BCP38 + تصفية الحافة.
- **المبسّط · Simplified:** عوامل التضخيم (54x لـDNS، 556x لـNTP، ~51,000x لـmemcached) من تقارير CISA/US-CERT
  وحوادث 2018 المنشورة. حجم الهجوم محسوب من عدد الـreflectors المعروض.

## 37 — استكشاف المنافذ · Port scanning

- **MITRE ATT&CK T1046 — Network Service Discovery** — https://attack.mitre.org/techniques/T1046/
- **CIS Controls v8.1 — Control 4 (Secure Configuration), Control 12 (Network Infrastructure)** — https://www.cisecurity.org/controls/v8
- **الضابط · Control:** رفض افتراضي + بوابة واحدة + مراجعة دورية للمنافذ.
- **المبسّط · Simplified:** نسخ الخدمات معروضة كأمثلة شائعة؛ مفيش مسح حقيقي ولا اتصال.

## 38 — الشبكة المسطّحة · Flat network

- **MITRE ATT&CK T1021 — Remote Services** — https://attack.mitre.org/techniques/T1021/
- **NIST SP 800-53 Rev.5 — SC-7 Boundary Protection** — https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- **الضابط · Control:** تقسيم + جدار ناري بين الشرائح + محطة وسيطة للإدارة.
- **المبسّط · Simplified:** مخطط العناوين (/16 وشرائح /16) مبسّط؛ التقسيم الحقيقي غالبًا أدق (VLAN/VRF/أمن مجموعة).

## 39 — بروتوكولات مكشوفة · Cleartext protocols

- **MITRE ATT&CK T1040 — Network Sniffing** — https://attack.mitre.org/techniques/T1040/
- **RFC 4253 — SSH Transport Layer Protocol** — https://www.rfc-editor.org/rfc/rfc4253
- **الضابط · Control:** SSH بمفاتيح وSFTP بدل Telnet/FTP + منع الخروج على 21 و23.
- **المبسّط · Simplified:** الجلسات المعروضة نصية؛ مفيش التقاط حقيقي. كلمات السر وهمية.

## 40 — RDP مكشوف · Exposed RDP

- **MITRE ATT&CK T1133 — External Remote Services** — https://attack.mitre.org/techniques/T1133/
- **Microsoft — Remote Desktop Services security (NLA)** — https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-plan-secure-data-storage
- **CISA — RDP exposure guidance** — https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a
- **الضابط · Control:** لا RDP على الإنترنت + VPN بـMFA + محطة وسيطة + NLA.
- **المبسّط · Simplified:** عدد المحاولات قابل للتغيير بمنزلق وهو تمثيلي؛ مفيش اتصال RDP حقيقي.

## 41 — مرفق تصيّد بماكرو · Phishing attachment with a macro

- **MITRE ATT&CK T1566.001 — Spearphishing Attachment** — https://attack.mitre.org/techniques/T1566/001/
- **MITRE ATT&CK T1204.002 — User Execution: Malicious File** — https://attack.mitre.org/techniques/T1204/002/
- **CWE-506 — Embedded Malicious Code** — https://cwe.mitre.org/data/definitions/506.html
- **الضابط · Control:** حجب الماكرو القادم من الإنترنت + Mark-of-the-Web + تدريب المستخدم.
- **المبسّط · Simplified:** المستند والمرفق نصيان؛ مفيش تنفيذ ماكرو حقيقي ولا ملف Office فعلي.

## 42 — LNK وISO كمسار توصيل · LNK and ISO as a delivery path

- **MITRE ATT&CK T1204.002 — User Execution: Malicious File** — https://attack.mitre.org/techniques/T1204/002/
- **MITRE ATT&CK T1553.005 — Subvert Trust Controls: Mark-of-the-Web Bypass** — https://attack.mitre.org/techniques/T1553/005/
- **الضابط · Control:** قواعد تقليل سطح الهجوم (ASR) + منع تنفيذ الملفات من صور ISO/أقراص مركّبة + إظهار امتدادات الملفات.
- **المبسّط · Simplified:** مسار التوصيل معروض كسطور سجل؛ مفيش ملف LNK أو ISO بيتفتح فعلًا.

## 43 — سلسلة الفدية في خمس حلقات · The ransomware kill chain in five links

- **MITRE ATT&CK T1486 — Data Encrypted for Impact** — https://attack.mitre.org/techniques/T1486/
- **MITRE ATT&CK T1078 — Valid Accounts** — https://attack.mitre.org/techniques/T1078/
- **CISA #StopRansomware Guide** — https://www.cisa.gov/stopransomware/ransomware-guide
- **الضابط · Control:** أقل صلاحية (حساب مسؤول منفصل)، كشف سلوكي على التشفير بالجملة، نسخ احتياطي غير قابل للتغيير، وخطة استجابة.
- **المبسّط · Simplified:** عدد الملفات المشفّرة رقم تمثيلي؛ مفيش تشفير حقيقي ولا كتابة على القرص.

## 44 — حذف نسخ الظل · Deleting shadow copies

- **MITRE ATT&CK T1490 — Inhibit System Recovery** — https://attack.mitre.org/techniques/T1490/
- **NIST SP 800-184 — Guide for Cybersecurity Event Recovery** — https://csrc.nist.gov/pubs/sp/800/184/final
- **الضابط · Control:** نسخ احتياطي غير متصل (3-2-1) + حساب خدمة النسخ محمي + تنبيه على حذف الظلال.
- **المبسّط · Simplified:** الأمر معروض كنص سجل؛ مفيش `vssadmin` بيتنفّذ ولا أي مساس بنظام الملفات.

## 45 — تحليل ساكن لملف مشبوه · Static analysis of a suspicious file

- **MITRE ATT&CK T1027 — Obfuscated Files or Information** — https://attack.mitre.org/techniques/T1027/
- **YARA — documentation** — https://yara.readthedocs.io/
- **الضابط · Control:** فحص التوقيع، كشف التغليف، قواعد YARA، وفحص الملفات في بيئة معزولة قبل التشغيل.
- **المبسّط · Simplified:** الملف المعروض وهمي؛ «البصمات» نصية ومكتوبة في المحطة، مفيش تفكيك ثنائي حقيقي.

## 46 — تحليل سلوكي في صندوق رمل · Behavioural analysis in a sandbox

- **MITRE ATT&CK T1055 — Process Injection** — https://attack.mitre.org/techniques/T1055/
- **MITRE ATT&CK T1059.001 — Command and Scripting Interpreter: PowerShell** — https://attack.mitre.org/techniques/T1059/001/
- **الضابط · Control:** EDR على السلوك (مش على التوقيع) + عزل الشبكة + منع تنفيذ PowerShell المخفي.
- **المبسّط · Simplified:** أحداث الصندوق الرملي معروضة كنص؛ مفيش عزل حقيقي ولا تنفيذ كود.

## 47 — تجاوز سعة المخزن على المكدّس · Stack-based buffer overflow

- **CWE-121 — Stack-based Buffer Overflow** — https://cwe.mitre.org/data/definitions/121.html
- **MITRE ATT&CK T1203 — Exploitation for Client Execution** — https://attack.mitre.org/techniques/T1203/
- **الضابط · Control:** تجنب دوال نسخ بلا حدود، تحقق من الطول، ولغة/مكتبة آمنة الذاكرة.
- **المبسّط · Simplified:** الذاكرة معروضة كجدول بايتات؛ مفيش تنفيذ أصلي ولا عنوان حقيقي.

## 48 — تخفيفات الذاكرة: canary وNX وASLR · Memory mitigations

- **CWE-121 — Stack-based Buffer Overflow (mitigations)** — https://cwe.mitre.org/data/definitions/121.html
- **MITRE ATT&CK T1203 — Exploitation for Client Execution** — https://attack.mitre.org/techniques/T1203/
- **الضابط · Control:** تفعيل الثلاثة معًا في البناء (`-fstack-protector-strong`, `-z noexecstack`, `-pie -fPIE`) وبوابة فحص آلية.
- **المبسّط · Simplified:** العنوان العشوائي تمثيلي؛ مفيش عملية أصلية ولا كسر حقيقي للحماية.

## 49 — حقن عملية · Process injection

- **MITRE ATT&CK T1055 — Process Injection** — https://attack.mitre.org/techniques/T1055/
- **MITRE ATT&CK T1003.001 — OS Credential Dumping: LSASS Memory** — https://attack.mitre.org/techniques/T1003/001/
- **الضابط · Control:** منع الكتابة بين العمليات، LSASS كعملية محمية (RunAsPPL)، وCredential Guard.
- **المبسّط · Simplified:** أرقام العمليات ونتائج التفريغ تمثيلية؛ مفيش استدعاء API حقيقي ولا قراءة ذاكرة.

## 50 — الاستمرارية بأدوات النظام · Persistence with built-in tools

- **MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder** — https://attack.mitre.org/techniques/T1547/001/
- **MITRE ATT&CK T1218 — System Binary Proxy Execution** — https://attack.mitre.org/techniques/T1218/
- **الضابط · Control:** مراقبة Run والمهام والخدمات، تقييد LOLBins، وأقل صلاحية على الجهاز.
- **المبسّط · Simplified:** مفاتيح السجل والمهام معروضة كنص؛ مفيش تعديل سجل ولا إنشاء مهمة فعلية.

## 51 — قاعدة SIEM من الحدث للتنبيه · A SIEM rule from event to alert

- **MITRE ATT&CK T1110 — Brute Force** — https://attack.mitre.org/techniques/T1110/
- **NIST SP 800-92 — Guide to Computer Security Log Management** — https://csrc.nist.gov/pubs/sp/800/92/final
- **الضابط · Control:** عتبة + ارتباط بحدث لاحق + نافذة زمنية + مالك ومسار تصعيد للتنبيه.
- **المبسّط · Simplified:** أرقام التنبيهات والدقة تمثيلية ومحسوبة داخل المحطة؛ مفيش SIEM حقيقي.

## 52 — تحليل السجلات وخط زمني · Log analysis and a timeline

- **MITRE ATT&CK T1070 — Indicator Removal** — https://attack.mitre.org/techniques/T1070/
- **NIST SP 800-92 — Guide to Computer Security Log Management** — https://csrc.nist.gov/pubs/sp/800/92/final
- **الضابط · Control:** توصيل كل المصادر لساعة موحّدة + تنبيه لو مصدر وقف يبعت.
- **المبسّط · Simplified:** الأحداث نصية ومكتوبة داخل المحطة؛ مفيش استعلام على سجلات حقيقية.

## 53 — خط أنابيب السجلات والتطبيع · The log pipeline and normalization

- **MITRE ATT&CK T1562.006 — Impair Defenses: Indicator Blocking** — https://attack.mitre.org/techniques/T1562/006/
- **NIST SP 800-92 — Guide to Computer Security Log Management** — https://csrc.nist.gov/pubs/sp/800/92/final
- **الضابط · Control:** قاعدة تفكيك مختبرة لكل مصدر + مخطط حقول موحّد + تنبيه على نسبة السجلات غير المفكوكة.
- **المبسّط · Simplified:** السجلات الخام مختصرة؛ مفيش تفكيك حقيقي ولا حفظ للسجل الأصلي.

## 54 — قاعدة Sigma قابلة للنقل · A portable Sigma rule

- **SigmaHQ — Sigma, the generic signature format for SIEM systems** — https://github.com/SigmaHQ/sigma
- **MITRE ATT&CK T1059.001 — PowerShell** — https://attack.mitre.org/techniques/T1059/001/
- **الضابط · Control:** ترجمة القاعدة + اختبارها على عيّنة من كل منصة قبل النشر، ورفض النشر لو المطابقات صفر.
- **المبسّط · Simplified:** الترجمة معروضة كنص؛ مفيش sigma-cli ولا منصة SIEM فعلية.

## 55 — تجاوز IDS · Evading the IDS

- **MITRE ATT&CK T1027 — Obfuscated Files or Information** — https://attack.mitre.org/techniques/T1027/
- **MITRE ATT&CK T1071.001 — Web Protocols** — https://attack.mitre.org/techniques/T1071/001/
- **الضابط · Control:** إعادة تجميع الجلسة + فك الترميز في طبقة التطبيق + كشف سلوكي على الميتاداتا المشفّرة.
- **المبسّط · Simplified:** الحزم والحمولات نصية؛ مفيش اعتراض شبكة حقيقي ولا TLS فعلي.

## 56 — فرز التنبيهات · Alert triage

- **NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **MITRE ATT&CK T1078 — Valid Accounts** — https://attack.mitre.org/techniques/T1078/
- **الضابط · Control:** إثراء تلقائي عند الفتح + معايير إغلاق واضحة + تسجيل سبب القرار إلزامي.
- **المبسّط · Simplified:** التنبيه والحقائق نصية؛ مفيش طابور تنبيهات حقيقي ولا محلل بشري.

## 57 — تيليمتري EDR وشجرة العمليات · EDR telemetry and the process tree

- **MITRE ATT&CK T1059.001 — PowerShell** — https://attack.mitre.org/techniques/T1059/001/
- **Microsoft Sysinternals — Sysmon** — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- **الضابط · Control:** قواعد على علاقة الأب بالابن وسطر الأوامر والاتصال، لا على اسم العملية.
- **المبسّط · Simplified:** الشجرة معروضة كنص؛ مفيش Sysmon ولا عملية حقيقية.

## 58 — مطابقة مؤشرات الاختراق · IOC matching

- **MITRE ATT&CK T1071 — Application Layer Protocol** — https://attack.mitre.org/techniques/T1071/
- **MISP — Open Source Threat Intelligence Platform** — https://www.misp-project.org/
- **الضابط · Control:** تقادم تلقائي حسب نوع المؤشر + وزن بالثقة والمصدر + كشف سلوكي مستقل عن المؤشرات.
- **المبسّط · Simplified:** أعداد المؤشرات والمطابقات تمثيلية؛ مفيش تغذية استخبارات حقيقية.

## 59 — إثراء التنبيه بالسياق · Enriching an alert with context

- **MITRE ATT&CK T1071.001 — Web Protocols** — https://attack.mitre.org/techniques/T1071/001/
- **NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **الضابط · Control:** إضافة ملكية العنوان وعمره وحالة الجهاز وسياق الفريق قبل عرض التنبيه، وتعلّم الحقل الناقص «غير معروف».
- **المبسّط · Simplified:** الحقول والقيم وهمية؛ مفيش استعلام WHOIS ولا منصة إثراء.

## 60 — هندسة الكشف وقياس التغطية · Detection engineering and coverage

- **MITRE ATT&CK — the knowledge base** — https://attack.mitre.org/
- **Atomic Red Team — tests mapped to ATT&CK** — https://github.com/redcanaryco/atomic-red-team
- **الضابط · Control:** قياس التغطية بثلاث طبقات (بيانات، قاعدة، اختبار محاكاة) وتحويل كل فجوة لمهمة بمالك وتاريخ.
- **المبسّط · Simplified:** الاختبار المعروض نصي؛ مفيش محاكاة خصم حقيقية ولا خريطة تغطية فعلية.

## 61 — خطة الاستجابة: أول عشر دقايق · The response plan

- **NIST SP 800-61 Rev. 2 — Incident Handling Guide** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **MITRE ATT&CK T1486 — Data Encrypted for Impact** — https://attack.mitre.org/techniques/T1486/
- **الضابط · Control:** خطة معتمدة بقائد ونائب، أربع مستويات خطورة بمعايير، مصفوفة اتصال، وخطوة أولى مكتوبة لكل سيناريو.
- **المبسّط · Simplified:** الأزمنة والأحداث تمثيلية؛ مفيش حادث حقيقي ولا فريق فعلي.

## 62 — الاحتواء بلا فقدان الدليل · Containment without losing evidence

- **NIST SP 800-61 Rev. 2 — Containment, eradication and recovery** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **MITRE ATT&CK T1486 — Data Encrypted for Impact** — https://attack.mitre.org/techniques/T1486/
- **الضابط · Control:** عزل شبكي (quarantine VLAN) مع قناة إدارة، تجميد العملية بدل قتلها، وصورة ذاكرة قبل أي تغيير.
- **المبسّط · Simplified:** العزل والقواعد معروضة كنص؛ مفيش محوّل شبكة حقيقي ولا جهاز مصاب.

## 63 — ترتيب جمع الأدلة · Order of volatility

- **NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response** — https://csrc.nist.gov/pubs/sp/800/86/final
- **MITRE ATT&CK T1055 — Process Injection** — https://attack.mitre.org/techniques/T1055/
- **الضابط · Control:** قائمة جمع مرتبة بالتطاير (ذاكرة، اتصالات، ملفات مؤقتة، قرص) بخطوات موقّتة وموثّقة.
- **المبسّط · Simplified:** الأزمنة والأحجام تمثيلية؛ مفيش أدوات جنائية حقيقية ولا صورة تُؤخذ فعلًا.

## 64 — صورة القرص والهاش · Disk imaging and hashing

- **NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response** — https://csrc.nist.gov/pubs/sp/800/86/final
- **الضابط · Control:** مانع كتابة، صورة bit-for-bit، هاش قبل وبعد متطابق، وكل قيمة موثّقة في نموذج الحفظ.
- **المبسّط · Simplified:** الهاش معروض مختصرًا (3f9c…a1)؛ مفيش تصوير قرص حقيقي ولا أداة تحقق.

## 65 — تحليل الذاكرة · Memory analysis

- **NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response** — https://csrc.nist.gov/pubs/sp/800/86/final
- **MITRE ATT&CK T1055 — Process Injection** — https://attack.mitre.org/techniques/T1055/
- **الضابط · Control:** صورة ذاكرة أول ما الحادث يتأكد وقبل العزل، وتحليلها بأداة معروفة مع ربطها بأحداث القرص.
- **المبسّط · Simplified:** نتائج التحليل مكتوبة في المحطة؛ مفيش صورة ذاكرة حقيقية ولا أداة مثل Volatility.

## 66 — الخط الزمني من آثار الملفات · Timeline from file artefacts

- **MITRE ATT&CK T1070.006 — Indicator Removal: Timestomp** — https://attack.mitre.org/techniques/T1070/006/
- **NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response** — https://csrc.nist.gov/pubs/sp/800/86/final
- **الضابط · Control:** خط زمني موحّد مع فحص منطقية لكل تاريخ مقابل وقت تثبيت النظام وآخر تحديث.
- **المبسّط · Simplified:** التواريخ أمثلة ثابتة داخل المحطة؛ مفيش تحليل نظام ملفات حقيقي.

## 67 — سلسلة الحفظ · Chain of custody

- **NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response** — https://csrc.nist.gov/pubs/sp/800/86/final
- **الضابط · Control:** نموذج موقّع لكل انتقال (مين، إمتى، إيه، ليه) + تخزين مقفول + فحص على نسخة عمل.
- **المبسّط · Simplified:** النموذج معروض كسطور؛ مفيش خزانة أدلة حقيقية ولا نظام توقيع.

## 68 — تقرير الحادث لثلاثة قرّاء · The incident report

- **NIST SP 800-61 Rev. 2 — Incident reporting** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **الضابط · Control:** قالب بأقسام (ملخص، خط زمني، تحليل، أثر، إجراءات، ما تبقّى) ودليل لكل ادعاء + مراجعة قانونية.
- **المبسّط · Simplified:** التقرير نموذجي؛ مفيش مستند فعلي ولا مراجعة قانونية حقيقية.

## 69 — الدرس المستفاد · Lessons learned

- **NIST SP 800-61 Rev. 2 — Post-incident activity** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **الضابط · Control:** كل درس بيتحوّل لبند بمالك وتاريخ واختبار يثبت التغيير، والبنود بتتابع في مراجعة دورية.
- **المبسّط · Simplified:** البنود أمثلة؛ مفيش نظام تذاكر حقيقي ولا متابعة فعلية.

## 70 — تمرين الطاولة · Tabletop exercise

- **CISA — Tabletop Exercise Packages** — https://www.cisa.gov/resources-tools/services/tabletop-exercise-packages
- **NIST SP 800-61 Rev. 2 — Preparing for incident handling** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **الضابط · Control:** تمرين دوري بسيناريو جديد، مدير يسجّل كل تردّد، تقرير بثلاث فجوات، وبنود تُختبر في التمرين التالي.
- **المبسّط · Simplified:** السيناريو نصي؛ مفيش جلسة تمرين حقيقية ولا مشاركين.

## 71 — تقييم CVSS · CVSS scoring

- **FIRST — CVSS v3.1 Specification Document** — https://www.first.org/cvss/v3-1/specification-document
- **MITRE ATT&CK T1190 — Exploit Public-Facing Application** — https://attack.mitre.org/techniques/T1190/
- **الضابط · Control:** درجة أساسية مسجّلة + سياق بيئي (تعرّض، بيانات، ضابط تعويضي) + أولوية بمهلة ومالك.
- **المبسّط · Simplified:** الدرجة المعروضة محسوبة يدويًا كمتجه CVSS v3.1؛ مفيش ماسح ثغرات ولا CVE حقيقي.

## 72 — إدارة الترقيع · Patch management

- **CISA — BOD 19-02: Mitigate Vulnerabilities** — https://www.cisa.gov/news-events/directives/bod-19-02-mitigate-vulnerabilities
- **الضابط · Control:** جرد آلي، مالك لكل نظام، مهل لكل تصنيف خطورة، واستثناء موثّق بتاريخ انتهاء وضابط تعويضي.
- **المبسّط · Simplified:** الأعداد (703 جهاز، 291 منسي) تمثيلية؛ مفيش ماسح أصول حقيقي.

## 73 — التقسية وخط الأساس · Hardening and baselines

- **CIS Benchmarks** — https://www.cisecurity.org/cis-benchmarks
- **MITRE ATT&CK T1133 — External Remote Services** — https://attack.mitre.org/techniques/T1133/
- **الضابط · Control:** صورة خط أساس معتمدة + فحص انحراف دوري + تذكرة لكل تغيير غير مقصود.
- **المبسّط · Simplified:** المنافذ والخدمات أمثلة ثابتة؛ مفيش فحص جهاز حقيقي.

## 74 — النسخ الاحتياطي 3-2-1 · 3-2-1 backups

- **CISA — #StopRansomware Guide (data backup section)** — https://www.cisa.gov/stopransomware/ransomware-guide
- **MITRE ATT&CK T1490 — Inhibit System Recovery** — https://attack.mitre.org/techniques/T1490/
- **الضابط · Control:** 3-2-1 + نسخة غير قابلة للتغيير بحساب منفصل + اختبار استعادة ربع سنوي موثّق بزمن.
- **المبسّط · Simplified:** أزمنة الاستعادة والأحجام تمثيلية؛ مفيش نسخ ولا استعادة فعلية.

## 75 — ISO 27001 وبيان التطبيق · ISO 27001 and the statement of applicability

- **ISO/IEC 27001 — Information security management systems** — https://www.iso.org/standard/27001
- **الضابط · Control:** بيان تطبيق لكل ضابط (مطبّق/مستبعد) بمبرر مكتوب ومرجع لتقييم المخاطر ومالك، ومراجعة سنوية.
- **المبسّط · Simplified:** عدد الضوابط والأمثلة توضيحية؛ مفيش تدقيق حقيقي ولا وثائق ISMS فعلية.

## 76 — NIST CSF 2.0 · The NIST Cybersecurity Framework 2.0

- **NIST Cybersecurity Framework 2.0** — https://www.nist.gov/cyberframework
- **الضابط · Control:** ملف تعريفي بدرجة حالية ومستهدفة لكل وظيفة، والفجوة تتحول لبنود بمالك وتاريخ.
- **المبسّط · Simplified:** الدرجات (2.1، 3.0…) أمثلة توضيحية على مقياس 1-4؛ مفيش تقييم رسمي.

## 77 — PCI DSS وتقليل النطاق · PCI DSS and scope reduction

- **PCI Security Standards Council — PCI DSS** — https://www.pcisecuritystandards.org/standards/pci-dss/
- **MITRE ATT&CK T1530 — Data from Cloud Storage** — https://attack.mitre.org/techniques/T1530/
- **الضابط · Control:** إعادة توجيه الدفع لمزود + توكنة + عزل شبكي + توثيق النطاق ومراجعته ربع سنويًا.
- **المبسّط · Simplified:** أعداد الأنظمة وأسابيع التدقيق تمثيلية؛ مفيش بيئة دفع حقيقية.

## 78 — تقييم المخاطر · Risk assessment

- **NIST SP 800-30 Rev. 1 — Guide for Conducting Risk Assessments** — https://csrc.nist.gov/pubs/sp/800/30/r1/final
- **الضابط · Control:** مصفوفة احتمال/أثر موصوفة، مالك لكل خطر، معالجة بتاريخ، وقبول مكتوب ومؤقت.
- **المبسّط · Simplified:** السجل والأرقام أمثلة؛ مفيش تقييم مخاطر رسمي للمؤسسة.

## 79 — سجلات التدقيق · Audit logging

- **NIST SP 800-92 — Guide to Computer Security Log Management** — https://csrc.nist.gov/pubs/sp/800/92/final
- **MITRE ATT&CK T1070 — Indicator Removal** — https://attack.mitre.org/techniques/T1070/
- **الضابط · Control:** سجل خارج الجهاز للإضافة فقط، فصل صلاحية القراءة عن صلاحية التعديل، ومراجعة دورية موقّعة.
- **المبسّط · Simplified:** الأحداث نصية؛ مفيش سجل ويندوز حقيقي ولا منصة تجميع.

## 80 — مخاطر الموردين · Vendor risk

- **NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management** — https://csrc.nist.gov/pubs/sp/800/161/r1/final
- **MITRE ATT&CK T1195 — Supply Chain Compromise** — https://attack.mitre.org/techniques/T1195/
- **الضابط · Control:** تصنيف الموردين، دليل حديث للموردين الحرجين، بند إخطار وحق تدقيق، ومراجعة سنوية.
- **المبسّط · Simplified:** سجل الموردين والأعداد أمثلة؛ مفيش عقود ولا استبيانات حقيقية.

## 81 — التشفير أثناء التخزين · Encryption at rest

- **NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management** — https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- **MITRE ATT&CK T1552.001 — Unsecured Credentials: Credentials In Files** — https://attack.mitre.org/techniques/T1552/001/
- **الضابط · Control:** مفتاح في خدمة مفاتيح/HSM منفصلة، صلاحية واحدة، تسجيل كل فك تشفير، وتشفير غلاف.
- **المبسّط · Simplified:** الأوامر والنتائج نصية؛ مفيش قرص مشفر حقيقي ولا خدمة مفاتيح.

## 82 — إدارة المفاتيح · Key management

- **NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management** — https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- **الضابط · Control:** مفتاح لكل غرض، تدوير مجدول آلي، فصل مهام بين من ينشئ ومن يستخدم، وسجل استخدام.
- **المبسّط · Simplified:** المفاتيح والمدد أمثلة؛ مفيش KMS حقيقي ولا تدوير فعلي.

## 83 — إعداد TLS · TLS configuration

- **OWASP Transport Layer Security Cheat Sheet** — https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- **MITRE ATT&CK T1557 — Adversary-in-the-Middle** — https://attack.mitre.org/techniques/T1557/
- **الضابط · Control:** TLS 1.2 كحد أدنى و1.3 مفضّل، شيفرات حديثة، شهادة بتتجدد آليًا مع تنبيه، وHSTS.
- **المبسّط · Simplified:** نتيجة الفحص نصية؛ مفيش فحص TLS حقيقي ولا شهادة فعلية.

## 84 — أسرار في الكود · Secrets in code

- **OWASP Secrets Management Cheat Sheet** — https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- **MITRE ATT&CK T1552.001 — Credentials In Files** — https://attack.mitre.org/techniques/T1552/001/
- **الضابط · Control:** كشف آلي قبل الدفع، منع الدفع المباشر للفرع الرئيسي، خزنة أسرار، وإبطال فوري لأي مفتاح مكشوف.
- **المبسّط · Simplified:** المفاتيح المعروضة وهمية ومختصرة؛ مفيش مستودع حقيقي ولا خطاف فعلي.

## 85 — تخزين سحابي مكشوف · Exposed cloud storage

- **MITRE ATT&CK T1530 — Data from Cloud Storage** — https://attack.mitre.org/techniques/T1530/
- **CWE-284 — Improper Access Control** — https://cwe.mitre.org/data/definitions/284.html
- **الضابط · Control:** منع الوصول العام على مستوى المؤسسة، سياسة هوية، تشفير بمفتاح مُدار، تسجيل وصول، وفحص دوري.
- **المبسّط · Simplified:** الحاوية والأرقام وهمية؛ مفيش تخزين سحابي حقيقي ولا طلبات فعلية.

## 86 — صلاحيات السحابة · Cloud permissions

- **MITRE ATT&CK T1078.004 — Valid Accounts: Cloud Accounts** — https://attack.mitre.org/techniques/T1078/004/
- **CWE-269 — Improper Privilege Management** — https://cwe.mitre.org/data/definitions/269.html
- **الضابط · Control:** أقل صلاحية على مورد وفعل محددين، منع انتحال البشر لأدوار الخدمات، حدود على الحساب، ومراجعة استخدام.
- **المبسّط · Simplified:** السياسات معروضة كنص؛ مفيش حساب سحابي حقيقي.

## 87 — أمن الحاويات · Container security

- **OWASP Docker Security Cheat Sheet** — https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html
- **MITRE ATT&CK T1610 — Deploy Container** — https://attack.mitre.org/techniques/T1610/
- **الضابط · Control:** صورة مصغّرة مفحوصة، مستخدم غير جذر، نظام ملفات للقراءة فقط، إسقاط الصلاحيات، ومراقبة القبول.
- **المبسّط · Simplified:** الحاوية والأوامر نصية؛ مفيش حاوية حقيقية ولا محرّك تشغيل.

## 88 — خط البناء CI/CD · The CI/CD pipeline

- **MITRE ATT&CK T1195.002 — Compromise Software Supply Chain** — https://attack.mitre.org/techniques/T1195/002/
- **SLSA — Supply-chain Levels for Software Artefacts** — https://slsa.dev/
- **الضابط · Control:** مالك للملفات الحساسة (CODEOWNERS)، أسرار غير متاحة لطلبات الفروع، صلاحية مؤقتة، وتوقيع مربوط بالكوميت.
- **المبسّط · Simplified:** الملفات والطلبات نصية؛ مفيش مستودع ولا خط بناء حقيقي.

## 89 — سلسلة التوريد · Supply chain

- **MITRE ATT&CK T1195.002 — Compromise Software Supply Chain** — https://attack.mitre.org/techniques/T1195/002/
- **OWASP Dependency-Check** — https://owasp.org/www-project-dependency-check/
- **الضابط · Control:** نطاق محجوز للحزم الداخلية، مصدر واحد للسحب، قفل إصدارات بتجزئة، وSBOM يُفحص في البناء.
- **المبسّط · Simplified:** الحزم والأسماء وهمية؛ مفيش سحب حقيقي من مستودع.

## 90 — تشفير قاعدة البيانات · Database encryption

- **OWASP Cryptographic Storage Cheat Sheet** — https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html
- **CWE-311 — Missing Encryption of Sensitive Data** — https://cwe.mitre.org/data/definitions/311.html
- **الضابط · Control:** تشفير الحقول في التطبيق بمفتاح منفصل، فهرس آمن للبحث، ومفتاح في خدمة بصلاحية محدودة.
- **المبسّط · Simplified:** الاستعلامات والنتائج نصية؛ مفيش قاعدة بيانات حقيقية ولا تشفير فعلي.

## 91 — مكتب المساعدة · The helpdesk pretext

- **MITRE ATT&CK T1566 — Phishing** — https://attack.mitre.org/techniques/T1566/
- **الضابط · Control:** تحقق مستقل (اتصال على الرقم المسجّل)، موافقة مدير، توثيق كل إعادة تعيين، ومسار إضافي للحسابات الحساسة.
- **المبسّط · Simplified:** المكالمة والسكربت نصيان؛ مفيش مكتب مساعدة حقيقي ولا موظف.

## 92 — احتيال الفواتير · Invoice fraud

- **MITRE ATT&CK T1656 — Impersonation** — https://attack.mitre.org/techniques/T1656/
- **الضابط · Control:** تحقق بقناة مستقلة قبل أي تغيير في بيانات الدفع + موافقة ثانية + قفل بيانات المورد.
- **المبسّط · Simplified:** البريد والتحويل وهميان؛ مفيش نظام مدفوعات ولا مورد حقيقي.

## 93 — تصيّد مستهدف · Spear phishing

- **MITRE ATT&CK T1566.002 — Spearphishing Link** — https://attack.mitre.org/techniques/T1566/002/
- **الضابط · Control:** تحقق خارج البريد، إعادة كتابة الروابط وفحصها، تنبيه على النطاقات المشابهة، وDMARC reject.
- **المبسّط · Simplified:** الرسائل والنسب تمثيلية؛ مفيش حملة بريد حقيقية.

## 94 — مصادقة مقاومة للتصيّد · Phishing-resistant MFA

- **CISA — Implementing Phishing-Resistant MFA** — https://www.cisa.gov/resources-tools/resources/implementing-phishing-resistant-mfa
- **MITRE ATT&CK T1621 — Multi-Factor Authentication Request Generation** — https://attack.mitre.org/techniques/T1621/
- **الضابط · Control:** مفاتيح مرتبطة بالنطاق للحسابات الحساسة، رجوع آمن عند الفقد، ومنع مسار الأكواد على الأدوار الحرجة.
- **المبسّط · Simplified:** صفحة التصيّد وهمية؛ مفيش مُصادِق حقيقي ولا مفتاح فعلي.

## 95 — الثقة الصفرية · Zero trust

- **NIST SP 800-207 — Zero Trust Architecture** — https://csrc.nist.gov/pubs/sp/800/207/final
- **MITRE ATT&CK T1021 — Remote Services** — https://attack.mitre.org/techniques/T1021/
- **الضابط · Control:** تحقق صريح من الهوية والجهاز والسياق لكل طلب، جلسة قصيرة لكل تطبيق، وسحب تلقائي عند تغيّر حالة الجهاز.
- **المبسّط · Simplified:** الطلبات والقرارات نصية؛ مفيش وكيل وصول حقيقي.

## 96 — هوية الآلة · Machine identity

- **MITRE ATT&CK T1078.002 — Valid Accounts: Domain Accounts** — https://attack.mitre.org/techniques/T1078/002/
- **الضابط · Control:** هوية مُدارة بشهادة قصيرة العمر، صلاحية محددة، مالك مسجّل، ومراجعة استخدام ربع سنوية.
- **المبسّط · Simplified:** الحسابات والشهادات أمثلة؛ مفيش دومين حقيقي ولا تفريغ ذاكرة.

## 97 — برنامج التوعية · Awareness programme

- **NIST SP 800-50 — Building an IT Security Awareness and Training Program** — https://csrc.nist.gov/pubs/sp/800/50/final
- **MITRE ATT&CK T1566 — Phishing** — https://attack.mitre.org/techniques/T1566/
- **الضابط · Control:** محاكاة دورية، زر إبلاغ، تغذية راجعة فورية بلا لوم، ومقاييس (نقر، إبلاغ، زمن، تكرار).
- **المبسّط · Simplified:** النسب تمثيلية؛ مفيش موظفين ولا حملات حقيقية.

## 98 — الإبلاغ عن الحوادث · Incident reporting

- **NIST SP 800-61 Rev. 2 — Incident handling** — https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **الضابط · Control:** إبلاغ بضغطة، تذكرة آلية، رد وتحديث للمُبلّغ، وسياسة عدم مساءلة منشورة.
- **المبسّط · Simplified:** الأزمنة والأرقام تمثيلية؛ مفيش نظام تذاكر حقيقي.

## 99 — مقاييس الأمن للإدارة · Security metrics for the board

- **NIST Cybersecurity Framework 2.0 — measurement and reporting** — https://www.nist.gov/cyberframework
- **الضابط · Control:** أربعة مقاييس باتجاه ومقارنة، مصدر لكل رقم، وسطر قرار مطلوب بمالك وتاريخ.
- **المبسّط · Simplified:** الأرقام أمثلة؛ مفيش تقارير إدارة حقيقية.

## 100 — المحطة الختامية · The capstone chain

- **MITRE ATT&CK — Enterprise tactics overview** — https://attack.mitre.org/tactics/enterprise/
- **الضابط · Control:** ضابط لكل حلقة (بوابة، سياسة ماكرو، EDR، أقل صلاحية، عزل، نسخ غير قابل للتغيير) بلا نقطة فشل واحدة.
- **المبسّط · Simplified:** السلسلة معروضة كنص؛ مفيش تنفيذ حقيقي لأي حلقة.

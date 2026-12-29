# تشغيل نسخة DEPSCOPE الخاصة على الماك

فك الضغط في فولدر مستقل. مفيش حاجة محتاجة دمج أو رفع على GitHub. دي نسخة المشروع الأصلية من شغل Phase 4، ومش محتاجة تنسخ فوق ملفاتك القديمة.

## ١. جرّب التقرير فورًا

افتح **Open_Report.html** في Chrome أو Safari. جرّب فلتر HIGH وبعده Download PDF report. العينة فيها ٤ نتائج تجريبية، منها نتيجة سرّ مخفي، ومهمة واحدة فشلت عمدًا عشان تشوف فرق التغطية الناقصة. زر Open JSON report بيفتح ملف summary صادر من DEPSCOPE محليًا لحد ٣٢ ميجابايت. الصفحة دي للعرض والتصدير فقط.

هتلاقي نسختين للعينة في فولدر `delivery`. تقرير PDF بالإنجليزي وبيعرض أول ٦٠ نتيجة بترتيب الخطورة. النصوص الطويلة بتتقص، والحروف خارج ASCII بتظهر بعلامة استفهام. ملف JSON بيحافظ على الحروف الأصلية والتفاصيل المسموح بتصديرها. خليك حريص مع الملفين لأنهم ممكن يحتويوا أسماء مكتبات ومعلومات عن المشروع.

## ٢. شغّل الديمو الكامل

شغّل Docker Desktop. افتح Terminal واكتب `cd ` واسحب فولدر المشروع بعد فك الضغط للـTerminal واضغط Enter. نفّذ الأمر ده.

```bash
bash verify.sh --demo
```

- استنى لحد ما يظهر عنوان الواجهة والتوكن المؤقت في Terminal. التحميل الأول بياخد وقت ومساحة عشان صور Docker واعتماديات Go وNode.
- افتح [الواجهة المحلية](http://127.0.0.1:5178)، الصق التوكن في Demo token واضغط Connect.
- اختار الفحص من Scan history. هتلاقي التنفيذ من نوع mock. افتح Reports ونزّل PDF أو JSON. الديمو بيشغّل أربع مهام محاكاة، فممكن تشوف ٤/٤ ومن غير نتائج أمنية. عينة الصفحة المستقلة فيها بيانات أوضح للعرض.
- اضغط Ctrl+C في Terminal عشان توقف الديمو. قاعدة البيانات الخاصة بالديمو مؤقتة. مفيش اتصال بقاعدة مشروعك القديمة. الديمو مش بيشغّل أدوات الفحص الحقيقية.

## ٣. اختبار النسخة

شغّل الأمر ده من نفس الفولدر وDocker شغال.

```bash
bash verify.sh
```

الاختبارات بتستخدم PostgreSQL 16 مؤقتة. السكربت بيسجل نتائج التشغيل في فولدر جديد اسمه بيبدأ بـ `checks.` وبيكتب `result.txt` عند النجاح. راجع `backend.log` و`dashboard.log` في حالة الفشل. التحقق الكامل بيحتاج صور Docker واعتماديات خارجية. خليك محتفظ بالسجلات عندك لأنها ممكن تحتوي على تفاصيل بيئة التشغيل.

لو عندك Python 3 وNode 22 أو أحدث ومحتاج اختبارات التقرير ومراجعة البيانات من غير Docker، شغّل الأمر ده.

```bash
bash verify.sh --offline
```

## ٤. استخدام بياناتك الحقيقية

النسخة دي ما فيهاش قاعدة بياناتك أو توكناتك. لو بتشغّل الـAPI محليًا بنفس إعداداتك السابقة، استخدم البورت 8090، واسمح للعنوان `http://127.0.0.1:5178`، واستخدم هوية المالك الأصلية وتوكن عشوائي طويل. راجع `backend/.env.example`. الـAPI بيقرأ متغيرات البيئة من الـshell. وضع التشغيل المحلي بقى محتاج توكن حتى مع الفحص التجريبي.

شغّل `go run ./cmd/api` من مجلد `backend` بعد تجهيز البيئة، وفي Terminal تاني شغّل `npm ci && npm run dev` من مجلد `frontend-phase3`. اختار المشروع والفحص المحفوظ. سجل الفحوصات بيعرض آخر ١٠٠ فحص، وتقدر تفتح أي فحص أقدم بالـUUID. بدء فحص حقيقي جديد من الواجهة مربوط بمشروع الديمو المصرح به في `frontend-phase3/src/contracts.mjs`، وبيحتاج إعداد أدوات الفحص ومسار مشروع محلي موثوق وصورة حاوية معتمدة. مجرد كتابة رابط GitHub مش بيعمل clone أو scan.

## Technical configuration for stored reports

Production data routes remain disabled unless the operator explicitly configures the optional reader. This profile is intended for one owner behind a trusted HTTPS reverse proxy. It binds to loopback. Keep its database role read-only. Do not expose the Go port publicly. It does not provide interactive multi-user login.

- Set `APP_ENV=production`, `DATABASE_URL` and HTTPS-only `ALLOWED_ORIGINS`. Leave developer identity and demo token unset. Disable real scanning.
- Set `DEPSCOPE_READER_OWNER_ID` to an existing owner UUID. Set `DEPSCOPE_READER_SHA256` to the hexadecimal SHA-256 of a random high-entropy bearer token, without a trailing newline. Set `DEPSCOPE_READER_EXPIRES` to a future RFC 3339 time within 24 hours.
- The reader can only GET stored, owner-scoped data. Every request rechecks expiry. To revoke early, remove all three reader settings and restart the API. Keep the plaintext token out of the server environment, source tree, logs and shell history.
- Local development and test routes use `DEPSCOPE_DEV_USER_ID` plus `DEPSCOPE_DEMO_API_TOKEN`. The latter must be 32–4096 printable ASCII characters without spaces or commas. Use a random per-session value.

## ٥. اختبارات لوجينا M2 Phase 4 — كل التاسكات

من فولدر المشروع بعد فك الضغط:

```bash
bash verify-m2-phase4.sh
```

ده بيشغّل اختبارات T01–T05 المحلية، ويقيس التحقق من بيانات تجريبية. عشان تشغّل اختبارات Go وPostgreSQL والـbrowser في بيئة Docker منفصلة استخدم `bash verify-m2-phase4.sh --full`. التحقق من نتائج OSV الحقيقية يحتاج scan حقيقي محفوظ وAPI شغال. تفاصيل كل خطوة وحالة الاعتماد في `backend/docs/m2_phase4/PHASE4_ACCEPTANCE.md`. كل التعديلات خاصة ومفيش push.

## M3 Phase 4
Run `bash verify-m3-phase4.sh` for offline checks. See `backend/docs/m3_phase4/ACCEPTANCE.md` for live acceptance limitations.

M4 Phase 4: see backend/docs/m4_phase4/ACCEPTANCE.md. Offline checks and live prerequisites are documented separately.

## M6 Phase 4
See backend/docs/m6_phase4/ACCEPTANCE.md and verify-m6-phase4.sh. Offline evidence in delivery/m6-p4-offline.txt; live acceptance pending.

## M7 Phase 4
Run `bash verify-m7-phase4.sh` (or `--full` for Docker/release checks).
See `backend/docs/m7_phase4/ACCEPTANCE.md` and `PRIVATE_STAGING.md` in the same directory for the private team hosting checklist. No live GitHub webhook or hosted URL has been created.

## M8 Phase 4
Run `bash verify-m8-phase4.sh` for local validation. See `backend/docs/m8_phase4/ACCEPTANCE.md` for remaining full-stack/browser checks and scope. The offline viewer is still not a real scanner.

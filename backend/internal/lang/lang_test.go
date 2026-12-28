package lang

import "testing"

func TestArabic(t *testing.T) {
	name := func(s string) string { return Open + s + Close }
	for in, want := range map[string]string{
		"Update log4j-core to 2.25.4":                  "تحديث " + name("log4j-core") + " إلى " + name("2.25.4"),
		"We checked 1 parts and found 2 problems.":     "فحصنا مكوّنا واحدا ووجدنا مشكلتين.",
		"We checked 14 parts and found 105 problems.":  "فحصنا 14 مكوّنا ووجدنا 105 مشكلات.",
		"Remote code injection in Log4j":               "Remote code injection in Log4j",
		"mkdirp brings it in. If this is new, look up": "المكتبة " + name("mkdirp") + " هي التي تجلبها. If this is new, look up",
		"Severity high, 9.8 out of 10":                 "الخطورة عالية، " + name("9.8") + " من 10",
	} {
		if got := Arabic.T(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	if English.T("Today") != "Today" || Parse("xx") != English {
		t.Error("English must stay as it is")
	}
}

func TestCatalogue(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range arabic {
		if seen[p[0]] {
			t.Errorf("twice in the catalogue: %s", p[0])
		}
		seen[p[0]] = true
		have := map[string]bool{}
		for _, h := range hole.FindAllStringSubmatch(p[0], -1) {
			have[h[1]] = true
		}
		for _, h := range hole.FindAllStringSubmatch(p[1], -1) {
			if !have[h[1]] {
				t.Errorf("unknown placeholder in %s", p[1])
			}
		}
	}
}

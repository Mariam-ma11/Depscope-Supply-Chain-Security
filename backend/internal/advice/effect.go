// Package advice turns scanner results into words that a person without a
// security background can act on.
package advice

import (
	"regexp"
	"slices"
	"strings"
)

// An effect says what a weakness allows. It comes from the weakness type (CWE)
// or the words of the published advisory, so it is never a guess about the project.
// The list is ordered from the most to the least serious effect.
var effects = []struct {
	key  string
	text string
	cwe  string
}{
	{"run", "An attacker could run commands on {where}. That can give them full control of it.", "77 78 88 94 95 96 97 502 624 917 1336"},
	{"database", "An attacker could read or change what is stored in the database.", "89 90 564 643 943"},
	{"login", "An attacker could get in without the right account, or do things that only some people are allowed to do.", "250 266 269 276 280 281 284 285 287 288 289 290 294 302 303 304 305 306 307 384 425 521 613 620 639 640 732 798 862 863 1390"},
	{"files", "An attacker could read or change files on {where} that they should not reach.", "22 23 24 25 26 27 28 29 35 36 41 59 61 73 98 377 378 379 434 552"},
	{"memory", "An attacker could stop {where}, and in some cases take control of it.", "119 120 121 122 123 124 129 131 190 191 415 416 590 680 787 822 823 824 825 843 908"},
	{"behaviour", "An attacker could change how the software behaves. How far that goes depends on how the project uses this part.", "471 913 915 1321"},
	{"data", "Private information could leak to an attacker.", "125 126 127 200 201 203 204 205 208 209 212 215 226 256 311 312 313 319 359 402 497 522 524 532 538 540 548 549 598 668 922"},
	{"requests", "An attacker could use {where} to reach other systems that are closed to the outside.", "441 611 827 918"},
	{"page", "An attacker could show false content to visitors, or act in their name while they use the site.", "79 80 83 86 87 113 352 644 1004 1021 1275"},
	{"trust", "An attacker could pretend to be someone else, or change data on its way without being noticed.", "295 296 297 299 310 320 321 322 323 324 325 326 327 328 329 330 331 335 338 340 345 346 347 348 349 350 353 354 444 494 565 757 829 916 924 1240 1385"},
	{"link", "A link that looks safe could send visitors to a harmful site.", "601"},
	{"stop", "An attacker could make {where} very slow or stop it.", "369 400 401 404 405 407 409 410 459 476 617 674 703 755 770 771 772 776 789 834 835 1050 1284 1333"},
}

var byCWE = func() map[string]int {
	m := map[string]int{}
	for i, e := range effects {
		for _, n := range strings.Fields(e.cwe) {
			m["CWE-"+n] = i
		}
	}
	return m
}()

// Effect returns the most serious effect that the weakness types name, or "".
func Effect(cwes []string) string {
	best := len(effects)
	for _, c := range cwes {
		if i, ok := byCWE[strings.ToUpper(strings.TrimSpace(c))]; ok && i < best {
			best = i
		}
	}
	if best == len(effects) {
		return ""
	}
	return effects[best].key
}

// Some advisories name no weakness type, or one that says little. Then the
// words of the advisory itself decide, again from the most serious effect down.
var phrases = []struct {
	key string
	re  *regexp.Regexp
}{
	{"run", regexp.MustCompile(`(?i)remote code execution|\brce\b|arbitrary code|code execution|command injection|execut\w+ (?:of )?(?:arbitrary |malicious )?(?:code|command)|code injection|deserializ|sandbox (?:escape|breakout)`)},
	{"database", regexp.MustCompile(`(?i)sql injection|nosql injection`)},
	{"login", regexp.MustCompile(`(?i)authenti?cation bypass|authorization bypass|privilege|unauthorized access|access control|bypass(?:es)? (?:auth|access|permission)|improper auth|missing auth`)},
	{"files", regexp.MustCompile(`(?i)path traversal|directory traversal|arbitrary file|zip slip|symlink`)},
	{"memory", regexp.MustCompile(`(?i)buffer over|out-of-bounds|use.after.free|memory corruption|heap over|double free|integer overflow`)},
	{"behaviour", regexp.MustCompile(`(?i)prototype pollution`)},
	{"data", regexp.MustCompile(`(?i)information (?:disclosure|exposure|leak)|expos\w+ (?:of )?(?:sensitive|secret|credential)|leak|disclos`)},
	{"requests", regexp.MustCompile(`(?i)\bssrf\b|server.side request|xxe|xml external|request smuggling`)},
	{"page", regexp.MustCompile(`(?i)\bxss\b|cross.site|csrf|clickjack|html injection`)},
	{"trust", regexp.MustCompile(`(?i)certificate|signature|spoof|man.in.the.middle|cryptograph|timing attack|forg`)},
	{"link", regexp.MustCompile(`(?i)open redirect`)},
	{"stop", regexp.MustCompile(`(?i)denial.of.service|\bdos\b|\bredos\b|infinite (?:loop|recursion)|resource (?:exhaustion|consumption)|crash|panic|uncontrolled|regular expression|stack overflow|memory exhaustion`)},
}

// EffectOf reads the effect from the title of an advisory, then from the start
// of its text. It returns "" when neither says it.
func EffectOf(title, text string) string {
	if r := []rune(text); len(r) > 400 {
		text = string(r[:400])
	}
	for _, s := range []string{title, text} {
		for _, p := range phrases {
			if p.re.MatchString(s) {
				return p.key
			}
		}
	}
	return ""
}

// Worse returns the more serious of several effects.
func Worse(keys ...string) string {
	for _, e := range effects {
		if slices.Contains(keys, e.key) {
			return e.key
		}
	}
	return ""
}

func effectText(key, where string) string {
	for _, e := range effects {
		if e.key == key {
			return strings.ReplaceAll(e.text, "{where}", where)
		}
	}
	return ""
}

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPortablePlans(t *testing.T) {
	const pass = "Проверка-архива-🔒123"
	var q command
	json.Unmarshal([]byte(`{"Op":"exportPlans","Catalogue":{"Plans":[{"Name":"Дача","Host":"house.example.org","Upstream":true,"Place":{"Label":"Семья","Lat":"55,77","Lon":"31.0"},"Inventory":{"12:34:56:78:90:aa":{"Room":"Зал","Alias":"ТВ"}},"Token":"MUST_NOT_LEAK","Management":"MUST_NOT_LEAK","Digest":"MUST_NOT_LEAK","Pin":"MUST_NOT_LEAK"}]}}`), &q)
	q.Catalogue.Password = pass
	r, e := execute(q)
	if e != nil || !strings.HasPrefix(r.Archive, prefix37) || strings.Contains(r.Archive, "house") {
		t.Fatal(e)
	}
	q.Catalogue.Password = pass
	r2, _ := execute(q)
	if r.Archive == r2.Archive {
		t.Fatal("nonce reuse")
	}
	c := func(file, key string, existing ...draft) (report, error) {
		return execute(command{Op: "importPlans", Catalogue: &catalogue{Archive: file, Password: key, Existing: existing}})
	}
	out, e := c(r.Archive, pass)
	raw, _ := json.Marshal(out)
	if e != nil || len(out.Plans) != 1 || out.Plans[0].Inventory["12:34:56:78:90:aa"].Room != "Зал" || strings.Contains(string(raw), "MUST_NOT_LEAK") || strings.Contains(string(raw), pass) {
		t.Fatal("round-trip")
	}
	if dup, e := c(r.Archive, pass, draft{Host: "HOUSE.example.org"}); e != nil || len(dup.Plans) != 0 {
		t.Fatal("overwrite")
	}
	if _, e := c(r.Archive, pass+"a"); e == nil {
		t.Fatal("accepted wrong password")
	}
	for _, file := range []string{"", r.Archive[1:], r.Archive[:49] + "XQ" + r.Archive[53:], r.Archive + "=", strings.Repeat("x", maxArchiveSize+1)} {
		if _, e := c(file, pass); e == nil {
			t.Fatal("modified archive")
		}
	}
	for _, p := range []draft{{Name: "\n"}, {Name: "x", Host: "bad.test/path"}, {Name: "x", Router: "8.8.8.8"}, {Name: "x", Place: location{Lat: "NaN", Lon: "12"}}, {Name: "x", First: 3}} {
		if validDraft(p) {
			t.Fatal("invalid draft")
		}
	}
}
func TestFillOnlyMissing(t *testing.T) {
	const key = "This is a test passphrase 37"
	p := draft{Name: "Home", Host: "test.example.org", Place: location{Label: "New", Lat: "1", Lon: "2"}, Inventory: map[string]tag{phone: {Room: "Room 1"}, mesh: {Room: "Room 2"}}}
	r, e := execute(command{Op: "exportPlans", Catalogue: &catalogue{Password: key, Plans: []draft{p}}})
	if e != nil {
		t.Fatal(e)
	}
	old := draft{Name: p.Name, Host: p.Host, Place: location{Label: "Old"}, Inventory: map[string]tag{phone: {Room: "old"}}}
	fill := func(items ...draft) report {
		out, err := execute(command{Op: "importPlans", Catalogue: &catalogue{Password: key, FillMissing: true, Existing: items, Archive: r.Archive}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	v := fill(old)
	if len(v.Plans) != 1 || v.Plans[0].Match != 1 || v.Plans[0].Place.Label != "" || v.Plans[0].Place.Lat != "1" || len(v.Plans[0].Inventory) != 1 || v.Plans[0].Inventory[mesh].Room != "Room 2" {
		t.Fatal("merge mismatch")
	}
	if len(fill(old, old).Plans) != 0 {
		t.Fatal("ambiguous")
	}
	old.Host = "another.example.org"
	if len(fill(old).Plans) != 0 {
		t.Fatal("name-only match")
	}
}

func TestTransferPortablePasswordLimits(t *testing.T) {
	for _, pw := range []string{strings.Repeat("ё", 129), strings.Repeat("🔒", 65), "   too short   "} {
		if _, err := execute(command{Op: "exportPlans", Catalogue: &catalogue{Password: pw, Plans: []draft{{Name: "Дом"}}}}); err == nil {
			t.Fatal("accepted a password incompatible with device input limits")
		}
	}
}

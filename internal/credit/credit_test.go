// Copyright 2026 Alptekin Sünnetci
// SPDX-License-Identifier: Apache-2.0

package credit

import (
	"math"
	"path/filepath"
	"testing"
	"time"
)

func TestTracker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tsa_usage.json")
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	tr, err := Open(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if st := tr.Status(); st.Tracking || st.Total != 0 || st.PerDay != 0 || len(st.Days) != averageDays+1 {
		t.Fatalf("empty: %+v", st)
	}

	// Counting starts before a balance is known.
	tr.Use(1)
	now = now.Add(2 * time.Hour)
	tr.Use(1)
	st := tr.Status()
	if st.Tracking || st.Total != 2 || st.Today != 2 || math.Abs(st.PerDay-24) > 0.01 {
		t.Fatalf("first hours: %+v", st)
	}

	if err := tr.Add("admin", 0, ""); err == nil {
		t.Error("zero purchase accepted")
	}
	if err := tr.Set("admin", -1, ""); err == nil {
		t.Error("negative balance accepted")
	}
	if err := tr.Add("admin", 1000, "fatura 1"); err != nil {
		t.Fatal(err)
	}
	tr.Use(1)
	if st = tr.Status(); !st.Tracking || st.Balance != 999 || st.Basis != 1000 || st.Low {
		t.Fatalf("after purchase: %+v", st)
	}

	// Ten days of 24 stamps a day.
	for range 10 * 24 {
		now = now.Add(time.Hour)
		tr.Use(1)
	}
	st = tr.Status()
	if st.Balance != 999-240 || st.PerDay < 23 || st.PerDay > 25 || st.Low || st.RunsOut == "" {
		t.Fatalf("ten days: %+v", st)
	}
	if want := float64(st.Balance) / st.PerDay; math.Abs(st.DaysLeft-want) > 0.01 {
		t.Errorf("days left %v, want %v", st.DaysLeft, want)
	}

	// A purchase adds to the balance; the provider's figure replaces it.
	tr.Add("admin", 500, "")
	if st = tr.Status(); st.Balance != 759+500 || st.Basis != 1259 {
		t.Fatalf("second purchase: %+v", st)
	}
	tr.Set("admin", 100, "Kamu SM portalı")
	if st = tr.Status(); st.Balance != 100 || !st.Low || st.Exhausted || st.DaysLeft > 7 {
		t.Fatalf("under a week left is low: %+v", st)
	}
	if len(st.History) != 3 || st.History[0].Kind != "set" || st.History[0].Note != "Kamu SM portalı" {
		t.Errorf("history, newest first: %+v", st.History)
	}

	// Persisted, and the balance can run below zero (the provider refuses
	// then; the count keeps going so the next setting is right).
	tr.Use(120)
	tr2, err := Open(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if st = tr2.Status(); st.Balance != -20 || !st.Exhausted || !st.Low || st.Total != 2+1+240+120 {
		t.Fatalf("reloaded: %+v", st)
	}
	// A purchase after exhaustion starts from zero, not from the deficit.
	tr2.Add("admin", 1000, "")
	if st = tr2.Status(); st.Balance != 1000 {
		t.Fatalf("purchase after exhaustion: %+v", st)
	}

	// A tenth of the purchase left is low even at slow use.
	tr3, _ := Open(filepath.Join(t.TempDir(), "u.json"), clock)
	tr3.Set("admin", 10000, "")
	tr3.Set("admin", 999, "")
	if st = tr3.Status(); st.Low {
		t.Fatalf("setting resets the basis: %+v", st)
	}
	tr3.Add("admin", 9001, "")
	tr3.Use(9001)
	if st = tr3.Status(); !st.Low || st.Balance != 999 {
		t.Fatalf("under a tenth: %+v", st)
	}
}

func TestOldDaysPruned(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	tr, _ := Open(filepath.Join(t.TempDir(), "u.json"), func() time.Time { return now })
	tr.Use(5)
	now = now.AddDate(0, 0, keepDays+2)
	tr.Use(1)
	if len(tr.st.Days) != 1 {
		t.Fatalf("days: %v", tr.st.Days)
	}
	// Only the last averageDays days count towards the average.
	if st := tr.Status(); st.PerDay != 0 {
		t.Errorf("per day %v", st.PerDay)
	}
}

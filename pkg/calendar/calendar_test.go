package calendar

import (
	"strings"
	"testing"
	"time"
)

func date(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestCalendar(t *testing.T) {
	fund, err := Parse([]byte("timezone: America/New_York\nworkdays: [mon, tue, wed, thu, fri]\nholidays: [\"2027-01-18\"]\npublishAt: \"17:00\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	weekdays, _ := Builtin("weekdays")
	open, _ := Builtin("always-open")
	for name, c := range map[string]struct {
		got  time.Time
		want string
	}{
		// Friday 2027-01-15; Monday the 18th is a holiday
		"daily price, holiday":      {fund.NextPublication(date("2027-01-15T22:00:00Z")), "2027-01-19T22:00:00Z"},
		"published late at night":   {fund.NextPublication(date("2027-01-16T04:59:00Z")), "2027-01-19T22:00:00Z"},
		"daily price, summer time":  {fund.NextPublication(date("2027-07-06T21:00:00Z")), "2027-07-07T21:00:00Z"},
		"weekend does not count":    {weekdays.After(date("2027-01-15T15:00:00Z"), 24*time.Hour), "2027-01-18T15:00:00Z"},
		"updated on a day off":      {weekdays.After(date("2027-01-16T15:00:00Z"), time.Hour), "2027-01-18T01:00:00Z"},
		"always open":               {open.After(date("2027-01-15T15:00:00Z"), 24*time.Hour), "2027-01-16T15:00:00Z"},
		"two business days":         {weekdays.EndOfWorkday(date("2027-01-15T15:00:00Z"), 2), "2027-01-20T00:00:00Z"},
		"before the clocks go back": {fund.After(date("2027-11-05T04:00:00Z"), 24*time.Hour), "2027-11-06T04:00:00Z"},
	} {
		if got := c.got.UTC().Format(time.RFC3339); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// In these zones the clocks skip midnight or a whole day
func TestMissingMidnight(t *testing.T) {
	for zone, year := range map[string]int{"America/Santiago": 2027, "America/Havana": 2027, "Asia/Beirut": 2027, "Africa/Cairo": 2027, "Pacific/Apia": 2011} {
		c, err := Parse([]byte("timezone: " + zone + "\nworkdays: [mon, tue, wed, thu, fri]\npublishAt: \"00:30\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		for at := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC); at.Year() == year; at = at.Add(7 * time.Hour) {
			for _, end := range []time.Time{c.After(at, 24*time.Hour), c.EndOfWorkday(at, 1), c.NextPublication(at)} {
				if d := end.Sub(at); d <= 0 || d > 5*24*time.Hour {
					t.Fatalf("%s: %s gives %s", zone, at, end)
				}
			}
		}
	}
}

func TestParseErrors(t *testing.T) {
	for text, want := range map[string]string{
		"workdays: [mon]":                                      "timezone is required",
		"timezone: Mars/Base\nworkdays: [mon]":                 "unknown timezone",
		"timezone: UTC":                                        "at least one day",
		"timezone: UTC\nworkdays: [monday]":                    "unknown day",
		"timezone: UTC\nworkdays: [mon]\nholidays: [1.1.2027]": "not a date",
		"timezone: UTC\nworkdays: [mon]\npublishAt: \"25:00\"": "not a time",
		"timezone: UTC\nworkdays: [mon]\nother: 1":             "other",
	} {
		if _, err := Parse([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

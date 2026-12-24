// Package calendar knows on which days a price or a payout is expected
package calendar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // Windows has no time zone database

	"go.yaml.in/yaml/v3"
)

// Calendar is a set of working days in one time zone
type Calendar struct {
	zone     *time.Location
	workdays [7]bool
	holidays map[string]bool
	publish  *time.Duration // since midnight
}

var names = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// Builtin returns always-open or weekdays
func Builtin(name string) (*Calendar, bool) {
	c := &Calendar{zone: time.UTC, workdays: [7]bool{true, true, true, true, true, true, true}}
	switch name {
	case "always-open":
	case "weekdays":
		c.workdays[time.Saturday], c.workdays[time.Sunday] = false, false
	default:
		return nil, false
	}
	return c, true
}

// Parse reads a calendar file
func Parse(raw []byte) (*Calendar, error) {
	var f struct {
		Timezone  string   `yaml:"timezone"`
		Workdays  []string `yaml:"workdays"`
		Holidays  []string `yaml:"holidays"`
		PublishAt string   `yaml:"publishAt"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	c := &Calendar{holidays: map[string]bool{}}
	var err error
	if f.Timezone == "" || f.Timezone == "Local" {
		return nil, errors.New("timezone is required, for example America/New_York")
	}
	if c.zone, err = time.LoadLocation(f.Timezone); err != nil {
		return nil, fmt.Errorf("unknown timezone %q", f.Timezone)
	}
	for _, d := range f.Workdays {
		i := slices.Index(names, strings.ToLower(d))
		if i < 0 {
			return nil, fmt.Errorf("unknown day %q; use mon, tue, wed, thu, fri, sat, sun", d)
		}
		c.workdays[i] = true
	}
	if !slices.Contains(c.workdays[:], true) {
		return nil, errors.New("workdays needs at least one day")
	}
	for _, h := range f.Holidays {
		if _, err := time.Parse(time.DateOnly, h); err != nil {
			return nil, fmt.Errorf("holiday %q is not a date such as 2027-01-01", h)
		}
		c.holidays[h] = true
	}
	if f.PublishAt != "" {
		t, err := time.Parse("15:04", f.PublishAt)
		if err != nil {
			return nil, fmt.Errorf("publishAt %q is not a time such as 17:00", f.PublishAt)
		}
		at := time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
		c.publish = &at
	}
	return c, nil
}

// Publishes tells whether the calendar names a time of publication
func (c *Calendar) Publishes() bool { return c.publish != nil }

func (c *Calendar) works(t time.Time) bool {
	return c.workdays[t.Weekday()] && !c.holidays[t.Format(time.DateOnly)]
}

// midnight starts the day that is n days after t
func (c *Calendar) midnight(t time.Time, n int) time.Time {
	y, m, d := t.Date()
	day := time.Date(y, m, d+n, 12, 0, 0, 0, time.UTC).Format(time.DateOnly)
	at := time.Date(y, m, d+n, 0, 0, 0, 0, c.zone)
	for at.Format(time.DateOnly) < day {
		at = at.Add(30 * time.Minute) // clocks skip midnight on this day
	}
	return at
}

// NextPublication is the publication time on the first working day after the day of t
func (c *Calendar) NextPublication(t time.Time) time.Time {
	day := c.workday(t.In(c.zone), 1)
	y, m, d := day.Date()
	return time.Date(y, m, d, int(*c.publish/time.Hour), int(*c.publish%time.Hour/time.Minute), 0, 0, c.zone)
}

// workday starts the nth working day after the day of t
func (c *Calendar) workday(t time.Time, n int) time.Time {
	day := c.midnight(t, 0)
	for n > 0 {
		if day = c.midnight(day, 1); c.works(day) {
			n--
		}
	}
	return day
}

// After adds working time to t: hours of days off do not count
func (c *Calendar) After(t time.Time, age time.Duration) time.Time {
	t = t.In(c.zone)
	for {
		next := c.midnight(t, 1)
		if c.works(t) {
			if left := next.Sub(t); age > left {
				age -= left
			} else {
				return t.Add(age)
			}
		}
		t = next
	}
}

// EndOfWorkday is the end of the nth working day after the day of t
func (c *Calendar) EndOfWorkday(t time.Time, n int) time.Time {
	return c.midnight(c.workday(t.In(c.zone), n), 1)
}

package main

import (
	"fmt"
	"os"
	"time"

	"github.com/xbuyan/orizu/checkin"
)

// runStatus reports the last check-in time and whether the switch is
// currently overdue. Unlike runCheckIn, there is no duress concern here —
// status is read-only and never accepts a passphrase, so there is nothing
// for this command to leak by varying its output.
func runStatus() error {
	s, err := loadState()
	if err != nil {
		return err
	}

	now := time.Now()
	last := s.LastCheckIn
	overdue := now.After(last.Add(checkin.Interval).Add(checkin.GracePeriod))

	fmt.Println("Last check-in:", last.Format(time.RFC3339))
	fmt.Println("Check-in interval:", checkin.Interval)
	fmt.Println("Grace period:", checkin.GracePeriod)

	deadline := last.Add(checkin.Interval).Add(checkin.GracePeriod)
	if overdue {
		fmt.Println("Status: OVERDUE since", deadline.Format(time.RFC3339))
	} else {
		fmt.Println("Status: OK — deadline", deadline.Format(time.RFC3339))
	}

	reportVaults(os.Stdout, s.Vaults, s.Identity.Public)

	in, err := loadInbox()
	if err != nil {
		return err
	}
	fmt.Println()
	if in.FetchedAt.IsZero() {
		fmt.Println("Release requests have not been looked for yet: run `orizu checkin`.")
		return nil
	}
	fmt.Println("Release requests, as last looked for", in.FetchedAt.Format("2006-01-02 15:04 MST")+":")
	threshold := 0
	if cfg, err := loadConfig(); err == nil {
		threshold = cfg.Threshold
	}
	in.report(os.Stdout, threshold, now)
	return nil
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/networkshard/shardlure/internal/store"
)

func runIntelYield(ctx context.Context, path string, args []string, now time.Time, out io.Writer) error {
	flags := flag.NewFlagSet("intel-yield", flag.ContinueOnError)
	const help = "usage: shardlure [-config CONFIG] intel-yield [--end-exclusive YYYY-MM-DD]"
	flags.SetOutput(io.Discard)
	var date string
	flags.StringVar(&date, "end-exclusive", "", "exclusive UTC end date (default: today's UTC midnight)")
	switch err := flags.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		_, err := fmt.Fprintln(out, help)
		return err
	case err != nil || flags.NArg() != 0:
		return errors.New(help)
	}
	end, err := store.IntelYieldEndDate(date, now)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	report, err := store.ReadSevenDayIntelYieldFile(ctx, path, end)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

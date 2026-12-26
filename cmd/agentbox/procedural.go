package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"agentbox/internal/procedural"
)

// cmdProcedural is the CLI of the standing text that every task and session starts with (§8): procedural set --file F and
// procedural show. show reads the stored file itself, so what it prints can be edited and set again.
func cmdProcedural(args []string) error {
	if len(args) == 0 {
		return errors.New("procedural: expected set or show")
	}
	fs := flag.NewFlagSet("procedural "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "set":
		file := fs.String("file", "", "the new standing text, whole (/dev/null: no text)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *file == "" {
			return errors.New("procedural set: --file is required (--file /dev/null sets no text)")
		}
		b, err := readUpTo(*file, procedural.Max)
		if err != nil {
			return err
		}
		if err := procedural.Check(string(b)); err != nil { // rootd's own check, before the text leaves here
			return fmt.Errorf("procedural set: %s: %w; nothing was sent", *file, err)
		}
		return adminCall(map[string]any{"op": "procedural.set", "body": string(b)}, "procedural set")
	case "show":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		text, err := procedural.Read(procedural.Path)
		if err != nil {
			return err
		}
		_, err = os.Stdout.WriteString(text)
		return err
	}
	return fmt.Errorf("procedural: unknown subcommand %q", args[0])
}

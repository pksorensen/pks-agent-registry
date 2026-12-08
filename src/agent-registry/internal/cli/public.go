package cli

import (
	"fmt"
	"os"
)

// runPublic manages anonymous pull (ADR 0007).
func runPublic(adm Admin, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "public: missing subcommand (add|remove|list)")
		return 2
	}
	switch args[0] {
	case "add":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "public add <owner>/<name>|<owner>/*")
			return 2
		}
		p, err := adm.AddPublic(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("%s is public: anyone may pull it without credentials\n", p)
		return 0
	case "remove":
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "public remove <owner>/<name>|<owner>/*")
			return 2
		}
		if err := adm.RemovePublic(args[1]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("%s is no longer public\n", args[1])
		return 0
	case "list":
		patterns, err := adm.ListPublic()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, p := range patterns {
			fmt.Println(p)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "public: unknown subcommand %q\n", args[0])
		return 2
	}
}

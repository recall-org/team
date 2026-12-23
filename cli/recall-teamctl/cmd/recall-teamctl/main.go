package main

import (
	"os"

	"github.com/lathe-cli/lathe/pkg/lathe"

	recallteamctl "github.com/recall-org/team/cli/recall-teamctl"
	"github.com/recall-org/team/cli/recall-teamctl/internal/generated"
)

func main() {
	os.Exit(lathe.Run(lathe.RunOptions{
		Manifest: recallteamctl.Manifest,
		Mount:    generated.MountModules,
	}))
}

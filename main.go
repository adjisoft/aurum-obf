package main

import (
	"os"

	"github.com/adjisoft/aurum-obf/internal/cli"
)

var version = "dev"

func main() {
	app := cli.App{Version: version}
	os.Exit(app.Run(os.Args[1:], os.Stdout, os.Stderr))
}

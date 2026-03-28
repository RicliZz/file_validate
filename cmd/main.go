package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/RicliZz/json_parser/internal/analyzer"
	"io"
	"log"
	"os"
	"path"

	"github.com/RicliZz/json_parser/internal/parser"
	"github.com/urfave/cli/v3"
)

func main() {
	cmd := &cli.Command{
		Name:  "config-analyzer",
		Usage: "Analyze YAML/JSON config files for security issues",
		Description: "Scans configuration files for dangerous settings like debug mode, " +
			"plaintext passwords, insecure TLS, wide permissions, and deprecated algorithms.",
		ArgsUsage: "<config-file>",
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:    "silent",
				Aliases: []string{"s"},
				Usage:   "Silent mode - output only issues without verbose info",
			},
			&cli.BoolFlag{
				Name:  "stdin",
				Usage: "Receive configuration from stdin",
			},
		},
		Action: func(ctx context.Context, cmd *cli.Command) error {
			isSilent := cmd.Bool("silent")
			isStdin := cmd.Bool("stdin")

			var fileName string
			var configData []byte
			var err error

			if !isStdin {
				if cmd.Args().Len() < 1 {
					return errors.New("need path to configuration file")
				}
				configPath := cmd.Args().First()
				_, fileName = path.Split(configPath)
				configData, err = os.ReadFile(configPath)
				if err != nil {
					return err
				}
			} else {
				configData, err = io.ReadAll(os.Stdin)
				if err != nil {
					return fmt.Errorf("failed to read stdin: %w", err)
				}
				if len(configData) == 0 {
					return fmt.Errorf("no data provided on stdin")
				}
			}
			parsed, err := parser.Parse(configData, fileName, isStdin)
			if err != nil {
				if errors.Is(err, parser.ErrUnsupportedFormat) {
					return fmt.Errorf("file %s have %w", fileName, err)
				}
			}
			findingProblems := analyzer.Analyze(parsed)
			findingProblems.PrintFindings(os.Stdout)
			if len(findingProblems.Finding) > 0 && !isSilent {
				return errors.New("security issues found")
			}
			return nil
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}

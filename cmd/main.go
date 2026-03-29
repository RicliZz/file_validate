package main

import (
	"context"
	"errors"
	"fmt"
	pb "github.com/RicliZz/file_validate/internal/gen"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const (
	serverAddr = "localhost:50051"
)

var (
	ErrAccessRight = "file permissions danger"
	Recommendation = "change the rights of other users: chmod {num}{num}0"
)

func main() {
	cmd := &cli.Command{
		Name:      "config-analyzer",
		Usage:     "Analyze YAML/JSON config files",
		ArgsUsage: "<config-file>",
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:    "silent",
				Aliases: []string{"s"},
				Usage:   "Do not exit with error",
			},
			&cli.BoolFlag{
				Name:  "stdin",
				Usage: "Read configuration from stdin",
			},
		},
		Action: run,
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, cmd *cli.Command) error {
	isSilent := cmd.Bool("silent")
	isStdin := cmd.Bool("stdin")

	var (
		configData   []byte
		fileName     string
		err          error
		accessDanger bool
	)

	if isStdin {
		fmt.Println("Write your file, Ctrl+D to finish")
		configData, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("failed to read stdin: %w", err)
		}
		if len(configData) == 0 {
			return errors.New("no data provided on stdin")
		}
	} else {
		if cmd.Args().Len() < 1 {
			return errors.New("need path to configuration file")
		}
		configPath := cmd.Args().First()
		fileName = filepath.Base(configPath)
		fileInfo, _ := os.Stat(configPath)
		fileMode := fileInfo.Mode()
		if fileMode&(1<<2) != 0 {
			accessDanger = true
		}
		configData, err = os.ReadFile(configPath)
		if err != nil {
			return err
		}
	}

	conn, err := grpc.NewClient(serverAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("failed to connect to analyzer: %w", err)
	}
	defer conn.Close()

	client := pb.NewValidatorServiceClient(conn)

	resp, err := client.Validate(ctx, &pb.ValidateInput{
		Config: configData,
		Format: detectFormat(fileName),
	})

	if err != nil {
		return fmt.Errorf("validate failed: %w", err)
	}
	if accessDanger {
		resp.Findings = append(resp.Findings, &pb.Finding{
			Severity:       pb.Severity_SEVERITY_HIGH,
			Message:        ErrAccessRight,
			Recommendation: Recommendation,
		})
	}
	printFindings(resp.Findings)

	if len(resp.Findings) > 0 && !isSilent {
		return errors.New("security issues found")
	}
	return nil
}

func detectFormat(fileName string) pb.Format {
	switch strings.ToLower(filepath.Ext(fileName)) {
	case ".json":
		return pb.Format_FORMAT_JSON
	case ".yaml", ".yml":
		return pb.Format_FORMAT_YAML
	default:
		return pb.Format_FORMAT_UNSPECIFIED
	}
}

func printFindings(findings []*pb.Finding) {
	if len(findings) == 0 {
		fmt.Println("No issues found.")
		return
	}
	fmt.Printf("Found %d issue(s):\n\n\n", len(findings))
	for i, f := range findings {
		fmt.Printf("[%d] %s: %s\n", i+1, severityLabel(f.Severity), f.Message)
		fmt.Printf("Path:           %s\n", f.Path)
		fmt.Printf("Recommendation: %s\n\n", f.Recommendation)
	}
}

func severityLabel(s pb.Severity) string {
	switch s {
	case pb.Severity_SEVERITY_HIGH:
		return "HIGH"
	case pb.Severity_SEVERITY_MEDIUM:
		return "MEDIUM"
	case pb.Severity_SEVERITY_LOW:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

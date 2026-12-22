package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// getBinaryName returns the platform-specific binary name
func getBinaryName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

// buildTestBinary builds the test binary and returns its path
func buildTestBinary(t *testing.T, name string) (string, error) {
	binaryName := getBinaryName(name)
	binaryPath := filepath.Join(t.TempDir(), binaryName)

	cmd := exec.Command("go", "build", "-o", binaryPath, ".")
	cmd.Dir = "."
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return binaryPath, nil
}

// TestFlagParsing tests command line flag parsing with cases that terminate
// on their own (version exits immediately, invalid input exits with an error).
func TestFlagParsing(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{
			name:    "version flag",
			args:    []string{"-version"},
			wantErr: false,
		},
		{
			name:    "invalid mode",
			args:    []string{"-mode", "invalid", "-password", "secretpass"},
			wantErr: true,
		},
		{
			name:    "short password",
			args:    []string{"-mode", "server", "-password", "short"},
			wantErr: true,
		},
		{
			name:    "invalid encrypt method",
			args:    []string{"-mode", "server", "-password", "secretpass", "-encrypt", "bogus"},
			wantErr: true,
		},
		{
			name:    "invalid reverse-allow",
			args:    []string{"-mode", "server", "-password", "secretpass", "-reverse", "-reverse-allow", "not-a-port"},
			wantErr: true,
		},
		{
			name:    "invalid reverse-allow-ip",
			args:    []string{"-mode", "server", "-password", "secretpass", "-reverse", "-reverse-allow-ip", "not-an-ip"},
			wantErr: true,
		},
		{
			name:    "invalid reverse-map",
			args:    []string{"-mode", "client", "-password", "secretpass", "-reverse-map", "bad"},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binaryPath, err := buildTestBinary(t, "test_binary")
			if err != nil {
				t.Fatalf("Failed to build: %v", err)
			}

			cmd := exec.Command(binaryPath, tt.args...)
			err = cmd.Run()

			if tt.wantErr {
				if err == nil {
					t.Error("Expected error, got nil")
				}
			} else if err != nil {
				t.Errorf("Unexpected error: %v", err)
			}
		})
	}
}

// TestServerStartStop tests server lifecycle
func TestServerStartStop(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	binaryPath, err := buildTestBinary(t, "test_server")
	if err != nil {
		t.Fatalf("Failed to build: %v", err)
	}

	// Start server
	cmd := exec.Command(binaryPath, "-mode", "server", "-addr", "127.0.0.1:19080", "-password", "testpassword")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}

	// Wait for server to start
	time.Sleep(500 * time.Millisecond)

	// Stop server
	if err := cmd.Process.Kill(); err != nil {
		t.Errorf("Failed to stop server: %v", err)
	}
}

// TestClientServerIntegration tests the full client-server flow
func TestClientServerIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	binaryPath, err := buildTestBinary(t, "test_integration")
	if err != nil {
		t.Fatalf("Failed to build: %v", err)
	}

	// Start server
	serverCmd := exec.Command(binaryPath, "-mode", "server", "-addr", "127.0.0.1:19081", "-password", "secretpass", "-debug")
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer serverCmd.Process.Kill()

	// Wait for server to start
	time.Sleep(500 * time.Millisecond)

	// Start client
	clientCmd := exec.Command(binaryPath, "-mode", "client", "-local", "127.0.0.1:19082", "-server", "127.0.0.1:19081", "-password", "secretpass", "-debug")
	if err := clientCmd.Start(); err != nil {
		t.Fatalf("Failed to start client: %v", err)
	}
	defer clientCmd.Process.Kill()

	// Wait for client to start
	time.Sleep(500 * time.Millisecond)

	// Both processes should be running
	if serverCmd.ProcessState != nil {
		t.Error("Server process should be running")
	}
	if clientCmd.ProcessState != nil {
		t.Error("Client process should be running")
	}
}

// TestReverseFlagIntegration starts a server with reverse tunnels and a client
// with a reverse mapping and verifies both processes stay alive.
func TestReverseFlagIntegration(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	binaryPath, err := buildTestBinary(t, "test_reverse")
	if err != nil {
		t.Fatalf("Failed to build: %v", err)
	}

	serverCmd := exec.Command(binaryPath, "-mode", "server", "-addr", "127.0.0.1:19086", "-password", "secretpass",
		"-reverse", "-reverse-allow", "23389,24000-24010", "-reverse-bind", "127.0.0.1")
	if err := serverCmd.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer serverCmd.Process.Kill()

	time.Sleep(500 * time.Millisecond)
	if serverCmd.ProcessState != nil {
		t.Fatal("Server process should be running")
	}

	clientCmd := exec.Command(binaryPath, "-mode", "client", "-local", "127.0.0.1:19087", "-server", "127.0.0.1:19086",
		"-password", "secretpass", "-reverse-map", "23389:127.0.0.1:19087")
	if err := clientCmd.Start(); err != nil {
		t.Fatalf("Failed to start client: %v", err)
	}
	defer clientCmd.Process.Kill()

	time.Sleep(500 * time.Millisecond)
	if clientCmd.ProcessState != nil {
		t.Error("Client process should be running")
	}
}

// TestVerboseFlag tests the verbose flag
func TestVerboseFlag(t *testing.T) {
	binaryPath, err := buildTestBinary(t, "test_verbose")
	if err != nil {
		t.Fatalf("Failed to build: %v", err)
	}

	tests := []struct {
		name    string
		verbose bool
	}{
		{"verbose on", true},
		{"verbose off", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"-mode", "server", "-addr", "127.0.0.1:19083", "-password", "testpassword"}
			if tt.verbose {
				args = append(args, "-debug")
			}

			cmd := exec.Command(binaryPath, args...)
			if err := cmd.Start(); err != nil {
				t.Fatalf("Failed to start: %v", err)
			}

			time.Sleep(200 * time.Millisecond)
			cmd.Process.Kill()
		})
	}
}

// TestListenAddress tests different listen addresses
func TestListenAddress(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping in short mode")
	}

	addresses := []string{
		"127.0.0.1:19084",
		"127.0.0.1:19085",
	}

	for _, addr := range addresses {
		t.Run(addr, func(t *testing.T) {
			binaryPath, err := buildTestBinary(t, "test_listen")
			if err != nil {
				t.Fatalf("Failed to build: %v", err)
			}

			cmd := exec.Command(binaryPath, "-mode", "server", "-addr", addr, "-password", "testpassword")
			if err := cmd.Start(); err != nil {
				t.Fatalf("Failed to start server on %s: %v", addr, err)
			}
			defer cmd.Process.Kill()

			time.Sleep(200 * time.Millisecond)

			// Process should still be running
			if cmd.ProcessState != nil {
				t.Errorf("Server failed to start on %s", addr)
			}
		})
	}
}

// TestVersionOutput verifies the binary reports its version.
func TestVersionOutput(t *testing.T) {
	binaryPath, err := buildTestBinary(t, "test_version")
	if err != nil {
		t.Fatalf("Failed to build: %v", err)
	}

	cmd := exec.Command(binaryPath, "-version")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("Failed to run -version: %v", err)
	}
	if len(out) == 0 {
		t.Error("Expected version output, got none")
	}
	t.Logf("Version output: %s", string(out))
}

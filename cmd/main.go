package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	goconnectit "github.com/topxeq/goconnectit"
)

var version = "v1.3.0"

// reverseMappingSpecs collects repeated -reverse-map flags.
type reverseMappingSpecs []string

func (r *reverseMappingSpecs) String() string {
	return strings.Join(*r, ", ")
}

func (r *reverseMappingSpecs) Set(value string) error {
	*r = append(*r, value)
	return nil
}

func main() {
	showVersion := flag.Bool("version", false, "Show version information")
	mode := flag.String("mode", "server", "Mode: server or client")
	addr := flag.String("addr", "0.0.0.0:8888", "Server listening address (for server mode)")
	serverAddr := flag.String("server", "127.0.0.1:8888", "Server address (for client mode)")
	localAddr := flag.String("local", "127.0.0.1:1080", "Local SOCKS5 proxy address (for client mode)")
	password := flag.String("password", "12345678", "Encryption password")
	verbose := flag.Bool("debug", false, "Enable verbose mode")
	encrypt := flag.String("encrypt", "des", "Encryption method: des, txdef, txdee, or txde")
	flag.BoolVar(verbose, "v", false, "Enable verbose mode (shorthand)")

	reverse := flag.Bool("reverse", false, "Enable reverse tunnels (server mode)")
	reverseAllow := flag.String("reverse-allow", "", "Ports clients may register as reverse listeners, e.g. 13389,10022,20000-20100 (server mode, empty = allow all)")
	reverseAllowIP := flag.String("reverse-allow-ip", "", "Source IPs allowed to connect to reverse listeners, e.g. 192.168.1.5,10.0.0.0/8,172.16.0.10-172.16.0.20 (server mode, empty = allow all)")
	reverseBind := flag.String("reverse-bind", "", "Bind address for reverse listeners, e.g. an internal IP (server mode, empty = all interfaces)")
	reversePassword := flag.String("reverse-password", "", "Additional token for reverse registrations (checked by server, sent by client)")
	var reverseMaps reverseMappingSpecs
	flag.Var(&reverseMaps, "reverse-map", "Reverse mapping, repeatable: serverPort:localPort or serverPort:localHost:localPort (client mode)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("goconnectit %s\n", version)
		os.Exit(0)
	}

	if *mode != "server" && *mode != "client" {
		fmt.Printf("Invalid mode: %s. Mode must be 'server' or 'client'.\n", *mode)
		os.Exit(1)
	}

	if len(*password) < 8 {
		fmt.Println("Password must be at least 8 characters long.")
		os.Exit(1)
	}

	if *encrypt != "des" && *encrypt != "txdef" && *encrypt != "txdee" && *encrypt != "txde" {
		fmt.Printf("Invalid encryption method: %s. Must be 'des', 'txdef', 'txdee', or 'txde'.\n", *encrypt)
		os.Exit(1)
	}

	if *mode == "server" {
		if *reverse {
			s := goconnectit.NewServer(*addr, *password, *verbose, *encrypt)
			s.ReverseEnabled = true
			if *reverseAllow != "" {
				ranges, err := goconnectit.ParsePortRanges(*reverseAllow)
				if err != nil {
					fmt.Printf("Invalid -reverse-allow: %v\n", err)
					os.Exit(1)
				}
				s.ReverseAllowPorts = ranges
			}
			if *reverseAllowIP != "" {
				ipRanges, err := goconnectit.ParseIPRanges(*reverseAllowIP)
				if err != nil {
					fmt.Printf("Invalid -reverse-allow-ip: %v\n", err)
					os.Exit(1)
				}
				s.ReverseAllowIPs = ipRanges
			}
			s.ReverseBind = *reverseBind
			if *reversePassword != "" {
				s.ReversePassword = *reversePassword
			}
			fmt.Printf("Starting server on %s (encryption: %s, reverse tunnels enabled)...\n", *addr, *encrypt)
			err := s.Start()
			if err != nil {
				fmt.Printf("Starting server failed: %v\n", err)
				os.Exit(1)
			}
		} else {
			s := goconnectit.NewServer(*addr, *password, *verbose, *encrypt)
			fmt.Printf("Starting server on %s (encryption: %s)...\n", *addr, *encrypt)
			err := s.Start()
			if err != nil {
				fmt.Printf("Starting server failed: %v\n", err)
				os.Exit(1)
			}
		}
	} else {
		if *reverse {
			fmt.Println("Note: -reverse is a server-mode flag; use -reverse-map for client mappings")
		}
		c := goconnectit.NewClient(*serverAddr, *localAddr, *password, *verbose, *encrypt)
		for _, spec := range reverseMaps {
			m, err := goconnectit.ParseReverseMapping(spec)
			if err != nil {
				fmt.Printf("Invalid -reverse-map %q: %v\n", spec, err)
				os.Exit(1)
			}
			c.ReverseMappings = append(c.ReverseMappings, m)
		}
		if *reversePassword != "" {
			c.ReversePassword = *reversePassword
		}
		fmt.Printf("Starting client with local proxy on %s (encryption: %s)...\n", *localAddr, *encrypt)
		if len(c.ReverseMappings) > 0 {
			fmt.Printf("Reverse tunnels enabled with %d mapping(s)\n", len(c.ReverseMappings))
		}
		err := c.Start()
		if err != nil {
			fmt.Printf("Starting client failed: %v\n", err)
			os.Exit(1)
		}
	}
}

package goconnectit

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// TestNewServer tests creating a new server instance
func TestNewServer(t *testing.T) {
	addr := "0.0.0.0:8888"
	password := "12345678"
	verbose := false
	encryptMethod := "des"
	s := NewServer(addr, password, verbose, encryptMethod)
	if s.Addr != addr {
		t.Errorf("Expected server address to be %s, got %s", addr, s.Addr)
	}
	if s.Password != password {
		t.Errorf("Expected server password to be %s, got %s", password, s.Password)
	}
	if s.Verbose != verbose {
		t.Errorf("Expected server verbose to be %v, got %v", verbose, s.Verbose)
	}
	if s.EncryptMethod != encryptMethod {
		t.Errorf("Expected server encrypt method to be %s, got %s", encryptMethod, s.EncryptMethod)
	}
}

// TestNewClient tests creating a new client instance
func TestNewClient(t *testing.T) {
	serverAddr := "127.0.0.1:8888"
	localAddr := "127.0.0.1:1080"
	password := "12345678"
	verbose := false
	encryptMethod := "des"
	c := NewClient(serverAddr, localAddr, password, verbose, encryptMethod)
	if c.ServerAddr != serverAddr {
		t.Errorf("Expected server address to be %s, got %s", serverAddr, c.ServerAddr)
	}
	if c.LocalAddr != localAddr {
		t.Errorf("Expected local address to be %s, got %s", localAddr, c.LocalAddr)
	}
	if c.Password != password {
		t.Errorf("Expected client password to be %s, got %s", password, c.Password)
	}
	if c.Verbose != verbose {
		t.Errorf("Expected client verbose to be %v, got %v", verbose, c.Verbose)
	}
	if c.EncryptMethod != encryptMethod {
		t.Errorf("Expected client encrypt method to be %s, got %s", encryptMethod, c.EncryptMethod)
	}
}

// TestServerHandleConnectionWithValidData tests server handleConnection method with valid data
func TestServerHandleConnectionWithValidData(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "12345678", false, "des")

	// Test with normal data
	conn := &mockConn{data: []byte("test data")}
	s.handleConnection(conn)
}

// TestServerHandleConnectionWithReadError tests server handleConnection method with read error
func TestServerHandleConnectionWithReadError(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "12345678", false, "des")

	// Test with error in Read
	errConn := &mockConn{err: io.EOF}
	s.handleConnection(errConn)
}

// TestServerHandleConnectionWithWriteError tests server handleConnection method with write error
func TestServerHandleConnectionWithWriteError(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "12345678", false, "des")

	// Test with error in Write
	writeErrConn := &mockConn{data: []byte("test data"), err: io.EOF}
	s.handleConnection(writeErrConn)
}

// TestServerHandleConnectionWithInvalidPassword tests server handleConnection method with invalid password
func TestServerHandleConnectionWithInvalidPassword(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "short", false, "des") // Password is too short

	// Create a mock connection
	conn := &mockConn{data: []byte("test data")}

	// Handle the connection
	s.handleConnection(conn)
}

// TestEncryption tests the encryption and decryption functionality
func TestEncryption(t *testing.T) {
	password := "12345678"
	data := []byte("test data")

	// Create cipher
	block, err := des.NewCipher([]byte(password[:8]))
	if err != nil {
		t.Fatalf("Creating cipher failed: %v", err)
	}

	// Create encryption stream
	w := cipher.StreamWriter{S: cipher.NewCTR(block, []byte("00000000")), W: &mockWriter{}}
	_, err = w.Write(data)
	if err != nil {
		t.Fatalf("Encrypting data failed: %v", err)
	}

	// Create decryption stream
	r := cipher.StreamReader{S: cipher.NewCTR(block, []byte("00000000")), R: &mockReader{data: data}}
	buffer := make([]byte, len(data))
	n, err := r.Read(buffer)
	if err != nil && err != io.EOF {
		t.Fatalf("Decrypting data failed: %v", err)
	}
	if n != len(data) {
		t.Errorf("Expected to read %d bytes, got %d", len(data), n)
	}
}

// TestServerHandleConnection tests server handleConnection method
func TestServerHandleConnection(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "12345678", false, "des")

	// Test with normal data
	conn := &mockConn{data: []byte("test data")}
	s.handleConnection(conn)

	// Test with error in Read
	errConn := &mockConn{err: io.EOF}
	s.handleConnection(errConn)

	// Test with error in Write
	writeErrConn := &mockConn{data: []byte("test data"), err: io.EOF}
	s.handleConnection(writeErrConn)
}

// TestServerStart tests server Start method
func TestServerStart(t *testing.T) {
	// Pick the port up front: reading s.Addr while Start() runs in a
	// goroutine would race on the Addr field it assigns internally.
	port := pickFreePorts(t, 1, map[int]bool{})[0]
	addr := "127.0.0.1:" + strconv.Itoa(port)
	s := NewServer(addr, "12345678", false, "des")

	// Start the server in a goroutine
	errChan := make(chan error)
	go func() {
		errChan <- s.Start()
	}()

	// Give the server a moment to start
	time.Sleep(100 * time.Millisecond)

	// Send a test request to the server
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Errorf("Failed to connect to server: %v", err)
		return
	}
	defer conn.Close()

	// Send some data
	testData := []byte("test data")
	_, err = conn.Write(testData)
	if err != nil {
		t.Errorf("Failed to write to server: %v", err)
		return
	}

	// Read the response
	buffer := make([]byte, len(testData))
	_, err = conn.Read(buffer)
	if err != nil && err != io.EOF {
		t.Errorf("Failed to read from server: %v", err)
		return
	}

	// Close the server
	// Note: We can't directly close the server, but the test will exit and the goroutine will be cleaned up
	t.Log("Server Start test completed")
}

// TestClientStart tests client Start method
func TestClientStart(t *testing.T) {
	// Pick the local port up front: reading c.LocalAddr while Start() runs in
	// a goroutine would race on the LocalAddr field it assigns internally.
	port := pickFreePorts(t, 1, map[int]bool{})[0]
	localAddr := "127.0.0.1:" + strconv.Itoa(port)
	c := NewClient("127.0.0.1:12345", localAddr, "12345678", false, "des")

	// Start the client in a goroutine
	errChan := make(chan error)
	go func() {
		errChan <- c.Start()
	}()

	// Give the client a moment to start
	time.Sleep(100 * time.Millisecond)

	// Try to connect to the client's local proxy
	conn, err := net.Dial("tcp", localAddr)
	if err != nil {
		t.Errorf("Failed to connect to client: %v", err)
		return
	}
	defer conn.Close()

	// Send some data
	testData := []byte("test data")
	_, err = conn.Write(testData)
	if err != nil {
		t.Errorf("Failed to write to client: %v", err)
		return
	}

	// Note: We don't expect a response because the client can't connect to the server
	// But we can check that the client didn't crash
	t.Log("Client Start test completed")
}

// TestServerWithInvalidPassword tests server with invalid password
func TestServerWithInvalidPassword(t *testing.T) {
	s := NewServer("127.0.0.1:8888", "short", false, "des") // Password is too short

	// Create a mock connection
	conn := &mockConn{data: []byte("test data")}

	// Handle the connection
	s.handleConnection(conn)

	// Check if connection was closed
	t.Log("Server with invalid password test completed")
}

// TestTXDEFEncryption tests TXDEF encryption and decryption
func TestTXDEFEncryption(t *testing.T) {
	password := "12345678"
	data := []byte("test data")

	// Create TXDEF encrypt stream
	codeBytes := []byte(password)
	keyByte := codeBytes[len(codeBytes)-1]
	encryptStream := &txdefStream{
		code:    codeBytes,
		keyByte: keyByte,
		idx:     0,
	}

	// Encrypt data
	encrypted := make([]byte, len(data))
	encryptStream.XORKeyStream(encrypted, data)

	// Create TXDEF decrypt stream
	decryptStream := &txdefDecryptStream{
		code:    codeBytes,
		keyByte: keyByte,
		idx:     0,
	}

	// Decrypt data
	decrypted := make([]byte, len(encrypted))
	decryptStream.XORKeyStream(decrypted, encrypted)

	// Check if decrypted data matches original
	if string(decrypted) != string(data) {
		t.Errorf("TXDEF decrypted data doesn't match original: got %s, want %s", string(decrypted), string(data))
	}
}

// TestTXDEEEncryption tests TXDEE encryption and decryption
func TestTXDEEEncryption(t *testing.T) {
	password := "12345678"
	data := []byte("test data")

	// Create TXDEE encrypt stream
	codeBytes := []byte(password)
	keyByte := codeBytes[len(codeBytes)-1]
	encryptStream := &txdeeStream{
		code:    codeBytes,
		keyByte: keyByte,
		idx:     0,
	}

	// Encrypt data
	encrypted := make([]byte, len(data))
	encryptStream.XORKeyStream(encrypted, data)

	// Create TXDEE decrypt stream
	decryptStream := &txdeeDecryptStream{
		code:    codeBytes,
		keyByte: keyByte,
		idx:     0,
	}

	// Decrypt data
	decrypted := make([]byte, len(encrypted))
	decryptStream.XORKeyStream(decrypted, encrypted)

	// Check if decrypted data matches original
	if string(decrypted) != string(data) {
		t.Errorf("TXDEE decrypted data doesn't match original: got %s, want %s", string(decrypted), string(data))
	}
}

// TestTXDEEncryption tests TXDE encryption and decryption
func TestTXDEEncryption(t *testing.T) {
	password := "12345678"
	data := []byte("test data")

	// Create TXDE encrypt stream
	codeBytes := []byte(password)
	encryptStream := &txdeStream{
		code: codeBytes,
		idx:  0,
	}

	// Encrypt data
	encrypted := make([]byte, len(data))
	encryptStream.XORKeyStream(encrypted, data)

	// Create TXDE decrypt stream
	decryptStream := &txdeDecryptStream{
		code: codeBytes,
		idx:  0,
	}

	// Decrypt data
	decrypted := make([]byte, len(encrypted))
	decryptStream.XORKeyStream(decrypted, encrypted)

	// Check if decrypted data matches original
	if string(decrypted) != string(data) {
		t.Errorf("TXDE decrypted data doesn't match original: got %s, want %s", string(decrypted), string(data))
	}
}

// TestDESRoundtrip tests DES-CTR bidirectional encrypted connection over TCP
func TestDESRoundtrip(t *testing.T) {
	password := "12345678"

	// Use real TCP to avoid net.Pipe deadlock during IV exchange
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen error: %v", err)
	}
	defer listener.Close()

	serverReady := make(chan net.Conn)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			t.Errorf("Accept error: %v", err)
			close(serverReady)
			return
		}
		serverReady <- conn
	}()

	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	defer clientConn.Close()

	serverConn := <-serverReady
	if serverConn == nil {
		t.Fatal("Server connection failed")
	}
	defer serverConn.Close()

	// Both sides create encrypted streams concurrently (IV exchange requires both write+read)
	serverEncCh := make(chan netConn)
	go func() {
		enc, err := createDESStreams(password, serverConn)
		if err != nil {
			t.Errorf("Server createDESStreams error: %v", err)
			close(serverEncCh)
			return
		}
		serverEncCh <- enc
	}()

	clientEnc, err := createDESStreams(password, clientConn)
	if err != nil {
		t.Fatalf("Client createDESStreams error: %v", err)
	}

	serverEnc := <-serverEncCh
	if serverEnc == nil {
		t.Fatal("Server encrypted stream failed")
	}

	// Test client→server direction
	testData := []byte("hello world test data for DES CTR roundtrip")

	serverReadDone := make(chan struct{})
	go func() {
		buf := make([]byte, 1024)
		n, err := serverEnc.Read(buf)
		if err != nil {
			t.Errorf("Server read error: %v", err)
			close(serverReadDone)
			return
		}
		if string(buf[:n]) != string(testData) {
			t.Errorf("Server got %q, want %q", string(buf[:n]), string(testData))
		}
		close(serverReadDone)
	}()

	_, err = clientEnc.Write(testData)
	if err != nil {
		t.Fatalf("Client write error: %v", err)
	}
	<-serverReadDone

	// Test server→client direction
	responseData := []byte("response from server")
	clientReadDone := make(chan struct{})
	go func() {
		buf := make([]byte, 1024)
		n, err := clientEnc.Read(buf)
		if err != nil {
			t.Errorf("Client read error: %v", err)
			close(clientReadDone)
			return
		}
		if string(buf[:n]) != string(responseData) {
			t.Errorf("Client got %q, want %q", string(buf[:n]), string(responseData))
		}
		close(clientReadDone)
	}()

	_, err = serverEnc.Write(responseData)
	if err != nil {
		t.Fatalf("Server write error: %v", err)
	}
	<-clientReadDone
}

// TestDESFullRoundtrip tests DES-CTR with multiple sequential writes
func TestDESFullRoundtrip(t *testing.T) {
	password := "12345678"

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen error: %v", err)
	}
	defer listener.Close()

	serverReady := make(chan net.Conn)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			t.Errorf("Accept error: %v", err)
			close(serverReady)
			return
		}
		serverReady <- conn
	}()

	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	defer clientConn.Close()

	serverConn := <-serverReady
	if serverConn == nil {
		t.Fatal("Server connection failed")
	}
	defer serverConn.Close()

	serverEncCh := make(chan netConn)
	go func() {
		enc, err := createDESStreams(password, serverConn)
		if err != nil {
			t.Errorf("Server createDESStreams error: %v", err)
			close(serverEncCh)
			return
		}
		serverEncCh <- enc
	}()

	clientEnc, err := createDESStreams(password, clientConn)
	if err != nil {
		t.Fatalf("Client createDESStreams error: %v", err)
	}

	serverEnc := <-serverEncCh
	if serverEnc == nil {
		t.Fatal("Server encrypted stream failed")
	}

	// Multiple sequential writes from client to server
	messages := []string{"msg1", "msg2", "msg3_longer_message_for_testing"}

	for i, msg := range messages {
		serverReadDone := make(chan struct{})
		go func() {
			buf := make([]byte, 1024)
			n, err := serverEnc.Read(buf)
			if err != nil {
				t.Errorf("Server read error on msg %d: %v", i, err)
				close(serverReadDone)
				return
			}
			if string(buf[:n]) != msg {
				t.Errorf("Server got %q on msg %d, want %q", string(buf[:n]), i, msg)
			}
			close(serverReadDone)
		}()

		_, err := clientEnc.Write([]byte(msg))
		if err != nil {
			t.Fatalf("Client write error on msg %d: %v", i, err)
		}
		<-serverReadDone
	}
}

// TestTXDEFEncryptedConn tests TXDEF encrypted connection with chunked protocol
func TestTXDEFEncryptedConn(t *testing.T) {
	password := "12345678"
	data := []byte("hello world test data")

	codeBytes := []byte(password)
	sumT := int(sumBytes(codeBytes))
	addLen := int((sumT % 5) + 2)
	encIndex := sumT % addLen

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	clientEnc := &txdefEncryptedConn{
		conn:     clientConn,
		code:     codeBytes,
		addLen:   addLen,
		encIndex: encIndex,
	}

	serverEnc := &txdefEncryptedConn{
		conn:     serverConn,
		code:     codeBytes,
		addLen:   addLen,
		encIndex: encIndex,
	}

	done := make(chan bool)
	go func() {
		buf := make([]byte, 1024)
		n, err := serverEnc.Read(buf)
		if err != nil {
			t.Errorf("Server read error: %v", err)
			return
		}
		if string(buf[:n]) != string(data) {
			t.Errorf("TXDEF chunked: got %s, want %s", string(buf[:n]), string(data))
		}
		done <- true
	}()

	_, err := clientEnc.Write(data)
	if err != nil {
		t.Fatalf("Client write error: %v", err)
	}

	<-done
}

// TestTXDEEEncryptedConn tests TXDEE encrypted connection with chunked protocol
func TestTXDEEEncryptedConn(t *testing.T) {
	password := "12345678"
	data := []byte("hello world test data")

	codeBytes := []byte(password)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	clientEnc := &txdeeEncryptedConn{
		conn: clientConn,
		code: codeBytes,
	}

	serverEnc := &txdeeEncryptedConn{
		conn: serverConn,
		code: codeBytes,
	}

	done := make(chan bool)
	go func() {
		buf := make([]byte, 1024)
		n, err := serverEnc.Read(buf)
		if err != nil {
			t.Errorf("Server read error: %v", err)
			return
		}
		if string(buf[:n]) != string(data) {
			t.Errorf("TXDEE chunked: got %s, want %s", string(buf[:n]), string(data))
		}
		done <- true
	}()

	_, err := clientEnc.Write(data)
	if err != nil {
		t.Fatalf("Client write error: %v", err)
	}

	<-done
}

// mockWriter is a mock implementation of io.Writer for testing

type mockWriter struct {
	data []byte
}

func (m *mockWriter) Write(p []byte) (n int, err error) {
	m.data = append(m.data, p...)
	return len(p), nil
}

// mockReader is a mock implementation of io.Reader for testing

type mockReader struct {
	data []byte
	pos  int
}

func (m *mockReader) Read(p []byte) (n int, err error) {
	if m.pos >= len(m.data) {
		return 0, io.EOF
	}
	n = copy(p, m.data[m.pos:])
	m.pos += n
	return n, nil
}

// mockConn is a mock implementation of net.Conn for testing

type mockConn struct {
	data []byte
	pos  int
	err  error
}

func (m *mockConn) Read(b []byte) (n int, err error) {
	if m.err != nil {
		return 0, m.err
	}
	if m.pos >= len(m.data) {
		return 0, io.EOF
	}
	n = copy(b, m.data[m.pos:])
	m.pos += n
	return n, nil
}

func (m *mockConn) Write(b []byte) (n int, err error) {
	if m.err != nil {
		return 0, m.err
	}
	m.data = append(m.data, b...)
	return len(b), nil
}

func (m *mockConn) Close() error {
	return m.err
}

func (m *mockConn) LocalAddr() net.Addr {
	return &mockAddr{}
}

func (m *mockConn) RemoteAddr() net.Addr {
	return &mockAddr{}
}

func (m *mockConn) SetDeadline(t time.Time) error {
	return m.err
}

func (m *mockConn) SetReadDeadline(t time.Time) error {
	return m.err
}

func (m *mockConn) SetWriteDeadline(t time.Time) error {
	return m.err
}

// mockAddr is a mock implementation of net.Addr for testing

type mockAddr struct{}

func (m *mockAddr) Network() string {
	return "tcp"
}

func (m *mockAddr) String() string {
	return "127.0.0.1:0"
}

// ---------------------------------------------------------------------------
// Reverse tunnel tests
// ---------------------------------------------------------------------------

// TestFrameCodecRoundtrip tests mux frame encoding and decoding.
func TestFrameCodecRoundtrip(t *testing.T) {
	tests := []muxFrame{
		{Type: framePING, ConnID: 0},
		{Type: frameDATA, ConnID: 42, Payload: []byte("hello tunnel")},
		{Type: frameDATA, ConnID: 0xFFFFFFFF, Payload: bytes.Repeat([]byte{0xA5}, maxFramePayload)},
		{Type: frameREGACK, ConnID: 0, Payload: buildRegAckPayload(13389, false, "port in use")},
	}
	for i, f := range tests {
		var buf bytes.Buffer
		if err := writeFrame(&buf, f); err != nil {
			t.Fatalf("case %d: writeFrame error: %v", i, err)
		}
		got, err := readFrame(&buf)
		if err != nil {
			t.Fatalf("case %d: readFrame error: %v", i, err)
		}
		if got.Type != f.Type || got.ConnID != f.ConnID || !bytes.Equal(got.Payload, f.Payload) {
			t.Errorf("case %d: roundtrip mismatch: got type=%d connID=%d len=%d, want type=%d connID=%d len=%d",
				i, got.Type, got.ConnID, len(got.Payload), f.Type, f.ConnID, len(f.Payload))
		}
	}

	var buf bytes.Buffer
	if err := writeFrame(&buf, muxFrame{Type: frameDATA, Payload: make([]byte, 0x10000)}); err == nil {
		t.Error("Expected error for oversized payload, got nil")
	}
}

// TestParsePortRanges tests -reverse-allow spec parsing.
func TestParsePortRanges(t *testing.T) {
	ranges, err := ParsePortRanges("13389,10022,20000-20100")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	want := []PortRange{{13389, 13389}, {10022, 10022}, {20000, 20100}}
	if len(ranges) != len(want) {
		t.Fatalf("Got %d ranges, want %d", len(ranges), len(want))
	}
	for i, r := range want {
		if ranges[i] != r {
			t.Errorf("Range %d: got %v, want %v", i, ranges[i], r)
		}
	}

	if out, err := ParsePortRanges(""); err != nil || out != nil {
		t.Errorf("Empty spec: got %v, %v; want nil, nil", out, err)
	}

	for _, bad := range []string{"abc", "20000-100", "70000", "0", "1-", "-5"} {
		if _, err := ParsePortRanges(bad); err == nil {
			t.Errorf("Expected error for spec %q, got nil", bad)
		}
	}
}

// TestPortAllowed tests allow list membership.
func TestPortAllowed(t *testing.T) {
	var all []PortRange
	if !portAllowed(all, 1) || !portAllowed(all, 65535) {
		t.Error("Empty allow list must allow everything")
	}
	ranges, _ := ParsePortRanges("13389,20000-20100")
	if !portAllowed(ranges, 13389) || !portAllowed(ranges, 20000) || !portAllowed(ranges, 20100) {
		t.Error("Expected ports inside the allow list to be permitted")
	}
	if portAllowed(ranges, 13390) || portAllowed(ranges, 19999) || portAllowed(ranges, 20101) {
		t.Error("Expected ports outside the allow list to be rejected")
	}
}

// TestParseReverseMapping tests client reverse mapping spec parsing.
func TestParseReverseMapping(t *testing.T) {
	m, err := ParseReverseMapping("13389:3389")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if m.ServerPort != 13389 || m.Target != "127.0.0.1:3389" {
		t.Errorf("Got %+v, want {13389 127.0.0.1:3389}", m)
	}

	m, err = ParseReverseMapping("10022:192.168.1.8:22")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if m.ServerPort != 10022 || m.Target != "192.168.1.8:22" {
		t.Errorf("Got %+v, want {10022 192.168.1.8:22}", m)
	}

	for _, bad := range []string{"", "13389", "13389:", "abc:22", "13389:0", "13389:70000", "0:22", "13389:1:2:3"} {
		if _, err := ParseReverseMapping(bad); err == nil {
			t.Errorf("Expected error for spec %q, got nil", bad)
		}
	}
}

// dialWithRetry dials until success or a deadline, to absorb goroutine startup.
func dialWithRetry(t *testing.T, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("Dial %s failed: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// exchange writes msg to conn and expects the same bytes back (echo).
func exchange(t *testing.T, conn net.Conn, msg string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("Write error: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("Echo mismatch: got %q, want %q", string(buf), msg)
	}
}

// dialReverseControl performs the encrypted reverse handshake by hand so tests
// can simulate clients dying and reconnecting.
func dialReverseControl(t *testing.T, serverAddr, encrypt, password, token string) netConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("Control dial error: %v", err)
	}
	enc, err := createEncryptedStreams(encrypt, password, raw)
	if err != nil {
		t.Fatalf("Encrypted streams error: %v", err)
	}
	tk := []byte(token)
	hs := make([]byte, 0, 6+len(tk))
	hs = append(hs, reverseMagicRequest...)
	hs = append(hs, byte(len(tk)>>8), byte(len(tk)))
	hs = append(hs, tk...)
	if _, err := enc.Write(hs); err != nil {
		t.Fatalf("Handshake write error: %v", err)
	}
	reply := make([]byte, 4)
	enc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(enc, reply); err != nil {
		t.Fatalf("Handshake reply error: %v", err)
	}
	enc.SetReadDeadline(time.Time{})
	if string(reply) != reverseMagicAccept {
		t.Fatalf("Unexpected handshake reply %q", string(reply))
	}
	return enc
}

// sendReg sends a REG frame and checks the REGACK result.
func sendReg(t *testing.T, mc netConn, port int, target string, wantOK bool) {
	t.Helper()
	mc.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := writeFrame(mc, muxFrame{Type: frameREG, Payload: buildRegPayload(port, target)}); err != nil {
		t.Fatalf("REG write error: %v", err)
	}
	mc.SetReadDeadline(time.Now().Add(3 * time.Second))
	f, err := readFrame(mc)
	mc.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatalf("REGACK read error: %v", err)
	}
	if f.Type != frameREGACK {
		t.Fatalf("Got frame type %d, want REGACK", f.Type)
	}
	ok := len(f.Payload) > 2 && f.Payload[2] == regAckOK
	if ok != wantOK {
		t.Fatalf("REGACK ok=%v (payload %v), want ok=%v", ok, f.Payload, wantOK)
	}
}

// pickFreePorts returns n distinct free TCP ports on 127.0.0.1.
func pickFreePorts(t *testing.T, n int, used map[int]bool) []int {
	t.Helper()
	var out []int
	for len(out) < n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen error: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if !used[port] {
			used[port] = true
			out = append(out, port)
		}
	}
	return out
}

// TestReverseTunnelEndToEnd covers the full reverse tunnel lifecycle:
//  1. a real Client tunnels server listener -> local echo service
//  2. when the control connection dies, the listener stays bound (WAITING),
//     incoming connections are parked, and a reconnecting control connection
//     takes the port over and flushes the parked connection
//  3. a healthy owner rejects a duplicate registration of the same port
//  4. ports outside the allow list are rejected
func TestReverseTunnelEndToEnd(t *testing.T) {
	// Echo service standing in for the client-side service (RDP/SSH).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Echo listen error: %v", err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().String()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				io.Copy(cc, cc)
				cc.Close()
			}(c)
		}
	}()

	ports := pickFreePorts(t, 3, map[int]bool{})
	portSrv, portA, portB := ports[0], ports[1], ports[2]
	serverAddr := "127.0.0.1:" + strconv.Itoa(portSrv)

	server := NewServer(serverAddr, "testpassword", false, "txde")
	server.ReverseEnabled = true
	server.ReverseAllowPorts = []PortRange{{Min: portA, Max: portA}, {Min: portB, Max: portB}}
	server.ReverseBind = "127.0.0.1"
	go server.Start()
	time.Sleep(100 * time.Millisecond)

	// Stage 1: real client, real mapping, full path.
	client := NewClient(serverAddr, "127.0.0.1:0", "testpassword", false, "txde")
	client.ReverseMappings = []ReverseMapping{{ServerPort: portA, Target: echoAddr}}
	go client.Start()
	time.Sleep(100 * time.Millisecond)

	conn1 := dialWithRetry(t, "127.0.0.1:"+strconv.Itoa(portA))
	exchange(t, conn1, "hello reverse tunnel")
	conn1.Close()

	// Stage 2: control conn dies; listener stays bound and parks conns; a
	// reconnecting control conn takes the port over and flushes the parked conn.
	mux1 := dialReverseControl(t, serverAddr, "txde", "testpassword", "")
	sendReg(t, mux1, portB, echoAddr, true)
	mux1.Close()
	time.Sleep(300 * time.Millisecond) // server marks the listener WAITING

	parked, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(portB), 2*time.Second)
	if err != nil {
		t.Fatalf("Parked dial error: %v", err)
	}

	mux2 := dialReverseControl(t, serverAddr, "txde", "testpassword", "")
	sendReg(t, mux2, portB, echoAddr, true) // takeover; REGACK precedes any OPEN

	mux2.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := readFrame(mux2)
	if err != nil {
		t.Fatalf("Expected OPEN for parked conn: %v", err)
	}
	if f.Type != frameOPEN {
		t.Fatalf("Got frame type %d, want OPEN", f.Type)
	}
	openID := f.ConnID
	if err := writeFrame(mux2, muxFrame{Type: frameOPENACK, ConnID: openID, Payload: []byte{regAckOK}}); err != nil {
		t.Fatalf("OPENACK write error: %v", err)
	}

	// Parked conn <-> control conn exchange through the resurrected session.
	parked.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := parked.Write([]byte("resurrected")); err != nil {
		t.Fatalf("Parked write error: %v", err)
	}
	f, err = readFrame(mux2)
	if err != nil {
		t.Fatalf("DATA read error: %v", err)
	}
	if f.Type != frameDATA || string(f.Payload) != "resurrected" {
		t.Fatalf("Got type=%d payload=%q, want DATA %q", f.Type, string(f.Payload), "resurrected")
	}
	if err := writeFrame(mux2, muxFrame{Type: frameDATA, ConnID: openID, Payload: []byte("resurrected-reply")}); err != nil {
		t.Fatalf("DATA write error: %v", err)
	}
	buf := make([]byte, len("resurrected-reply"))
	if _, err := io.ReadFull(parked, buf); err != nil {
		t.Fatalf("Parked read error: %v", err)
	}
	if string(buf) != "resurrected-reply" {
		t.Fatalf("Parked got %q, want %q", string(buf), "resurrected-reply")
	}
	parked.Close()

	// Stage 3: healthy owner rejects a duplicate registration.
	mux3 := dialReverseControl(t, serverAddr, "txde", "testpassword", "")
	sendReg(t, mux3, portB, echoAddr, false)
	mux3.Close()

	// Stage 4: port outside the allow list is rejected.
	mux4 := dialReverseControl(t, serverAddr, "txde", "testpassword", "")
	sendReg(t, mux4, portB+1, echoAddr, false)
	mux4.Close()

	mux2.Close()
}

// TestReverseDisabledRejectsHandshake verifies a server without reverse
// tunnels answers the handshake with GCNO.
func TestReverseDisabledRejectsHandshake(t *testing.T) {
	port := pickFreePorts(t, 1, map[int]bool{})[0]
	serverAddr := "127.0.0.1:" + strconv.Itoa(port)
	server := NewServer(serverAddr, "testpassword", false, "txde")
	go server.Start()
	time.Sleep(100 * time.Millisecond)

	raw, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("Dial error: %v", err)
	}
	defer raw.Close()

	enc, err := createEncryptedStreams("txde", "testpassword", raw)
	if err != nil {
		t.Fatalf("Encrypted streams error: %v", err)
	}
	hs := append([]byte(reverseMagicRequest), 0x00, 0x00)
	if _, err := enc.Write(hs); err != nil {
		t.Fatalf("Handshake write error: %v", err)
	}
	reply := make([]byte, 4)
	enc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(enc, reply); err != nil {
		t.Fatalf("Handshake reply error: %v", err)
	}
	if string(reply) != reverseMagicReject {
		t.Fatalf("Got reply %q, want %q", string(reply), reverseMagicReject)
	}
}

// TestParseIPRanges tests -reverse-allow-ip spec parsing.
func TestParseIPRanges(t *testing.T) {
	ranges, err := ParseIPRanges("192.168.1.5,10.0.0.0/8,172.16.0.10-172.16.0.20")
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if len(ranges) != 3 {
		t.Fatalf("Got %d ranges, want 3", len(ranges))
	}
	if !ranges[0].Start.Equal(net.ParseIP("192.168.1.5")) || !ranges[0].End.Equal(net.ParseIP("192.168.1.5")) {
		t.Errorf("Single IP: got %v-%v", ranges[0].Start, ranges[0].End)
	}
	if !ranges[1].Start.Equal(net.ParseIP("10.0.0.0")) || !ranges[1].End.Equal(net.ParseIP("10.255.255.255")) {
		t.Errorf("CIDR bounds: got %v-%v, want 10.0.0.0-10.255.255.255", ranges[1].Start, ranges[1].End)
	}
	if !ranges[2].Start.Equal(net.ParseIP("172.16.0.10")) || !ranges[2].End.Equal(net.ParseIP("172.16.0.20")) {
		t.Errorf("Dash range bounds: got %v-%v, want 172.16.0.10-172.16.0.20", ranges[2].Start, ranges[2].End)
	}

	if out, err := ParseIPRanges(""); err != nil || out != nil {
		t.Errorf("Empty spec: got %v, %v; want nil, nil", out, err)
	}

	for _, bad := range []string{"abc", "10.0.0.0/1000", "10.0.0.5-10.0.0.1", "1.2.3.4-", "1.2.3.4/x"} {
		if _, err := ParseIPRanges(bad); err == nil {
			t.Errorf("Expected error for spec %q, got nil", bad)
		}
	}
}

// TestIPAllowed tests source IP allow list membership.
func TestIPAllowed(t *testing.T) {
	var all []IPRange
	if !ipAllowed(all, net.ParseIP("1.2.3.4")) || !ipAllowed(all, net.ParseIP("::1")) {
		t.Error("Empty allow list must allow every source")
	}

	ranges, _ := ParseIPRanges("127.0.0.0/8,192.168.1.5")
	for _, ip := range []string{"127.0.0.1", "127.255.255.255", "192.168.1.5"} {
		if !ipAllowed(ranges, net.ParseIP(ip)) {
			t.Errorf("Expected %s to be allowed", ip)
		}
	}
	for _, ip := range []string{"128.0.0.1", "192.168.1.6", "192.168.1.4", "::1"} {
		if ipAllowed(ranges, net.ParseIP(ip)) {
			t.Errorf("Expected %s to be rejected", ip)
		}
	}
}

// TestReverseIPWhitelist verifies that reverse listeners only accept sources
// matching -reverse-allow-ip, and that an empty list accepts everything.
func TestReverseIPWhitelist(t *testing.T) {
	// Echo service standing in for the client-side service (RDP/SSH).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Echo listen error: %v", err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().String()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				io.Copy(cc, cc)
				cc.Close()
			}(c)
		}
	}()

	ports := pickFreePorts(t, 4, map[int]bool{})
	portSrv1, portSrv2 := ports[0], ports[1]
	portDenied, portAllowed := ports[2], ports[3]
	addr1 := "127.0.0.1:" + strconv.Itoa(portSrv1)
	addr2 := "127.0.0.1:" + strconv.Itoa(portSrv2)

	// Server 1: whitelist excludes 127.0.0.1, so local conns must be rejected.
	denied := NewServer(addr1, "testpassword", false, "txde")
	denied.ReverseEnabled = true
	denied.ReverseAllowPorts = []PortRange{{Min: portDenied, Max: portDenied}}
	denied.ReverseAllowIPs, err = ParseIPRanges("10.99.99.0/24")
	if err != nil {
		t.Fatalf("ParseIPRanges error: %v", err)
	}
	go denied.Start()
	time.Sleep(100 * time.Millisecond)

	// Server 2: whitelist includes 127.0.0.1, conns must pass through.
	allowed := NewServer(addr2, "testpassword", false, "txde")
	allowed.ReverseEnabled = true
	allowed.ReverseAllowPorts = []PortRange{{Min: portAllowed, Max: portAllowed}}
	allowed.ReverseAllowIPs, err = ParseIPRanges("127.0.0.0/8")
	if err != nil {
		t.Fatalf("ParseIPRanges error: %v", err)
	}
	go allowed.Start()
	time.Sleep(100 * time.Millisecond)

	client1 := NewClient(addr1, "127.0.0.1:0", "testpassword", false, "txde")
	client1.ReverseMappings = []ReverseMapping{{ServerPort: portDenied, Target: echoAddr}}
	go client1.Start()

	client2 := NewClient(addr2, "127.0.0.1:0", "testpassword", false, "txde")
	client2.ReverseMappings = []ReverseMapping{{ServerPort: portAllowed, Target: echoAddr}}
	go client2.Start()

	// Denied source: TCP connect succeeds (the listener accepts first), but the
	// server closes the connection before relaying anything.
	conn := dialWithRetry(t, "127.0.0.1:"+strconv.Itoa(portDenied))
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("Expected the connection to be rejected by the IP allow list, got data")
	}
	conn.Close()

	// Allowed source: full tunnel path works.
	conn2 := dialWithRetry(t, "127.0.0.1:"+strconv.Itoa(portAllowed))
	exchange(t, conn2, "whitelisted hello")
	conn2.Close()
}

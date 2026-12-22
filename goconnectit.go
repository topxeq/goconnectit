package goconnectit

import (
	"bytes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	Addr          string
	Password      string
	Verbose       bool
	EncryptMethod string

	// Reverse tunnel settings. ReverseEnabled must be set explicitly;
	// empty ReverseAllowPorts means all ports are allowed, an empty
	// ReverseBind means listeners bind to all interfaces, and an empty
	// ReverseAllowIPs means connections from any source are accepted.
	ReverseEnabled    bool
	ReverseAllowPorts []PortRange
	ReverseAllowIPs   []IPRange
	ReverseBind       string
	ReversePassword   string

	reverseMu        sync.Mutex
	reverseListeners map[int]*reverseListener
}

type Client struct {
	ServerAddr    string
	LocalAddr     string
	Password      string
	Verbose       bool
	EncryptMethod string

	// Reverse tunnel settings. When ReverseMappings is not empty the client
	// keeps a long-lived control connection to the server and re-registers
	// every mapping automatically after each reconnect.
	ReverseMappings []ReverseMapping
	ReversePassword string
}

func NewServer(addr, password string, verbose bool, encryptMethod string) *Server {
	return &Server{
		Addr:             addr,
		Password:         password,
		Verbose:          verbose,
		EncryptMethod:    encryptMethod,
		reverseListeners: make(map[int]*reverseListener),
	}
}

func NewClient(serverAddr, localAddr, password string, verbose bool, encryptMethod string) *Client {
	return &Client{
		ServerAddr:    serverAddr,
		LocalAddr:     localAddr,
		Password:      password,
		Verbose:       verbose,
		EncryptMethod: encryptMethod,
	}
}

func log(verbose bool, format string, args ...interface{}) {
	if verbose {
		timestamp := time.Now().Format("2006-01-02 15:04:05")
		fmt.Printf("[%s] %s\n", timestamp, fmt.Sprintf(format, args...))
	}
}

func sumBytes(data []byte) byte {
	var b byte = 0
	for i := 0; i < len(data); i++ {
		b += data[i]
	}
	return b
}

func getRandomByte() byte {
	b := make([]byte, 1)
	rand.Read(b)
	return b[0]
}

type txdefStream struct {
	code    []byte
	keyByte byte
	idx     int
}

func (s *txdefStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] + s.code[s.idx%len(s.code)] + byte(s.idx+1) + s.keyByte
		s.idx++
	}
}

type txdefDecryptStream struct {
	code    []byte
	keyByte byte
	idx     int
}

func (s *txdefDecryptStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] - s.code[s.idx%len(s.code)] - byte(s.idx+1) - s.keyByte
		s.idx++
	}
}

type txdeeStream struct {
	code    []byte
	keyByte byte
	idx     int
}

func (s *txdeeStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] + s.code[s.idx%len(s.code)] + byte(s.idx+1) + s.keyByte
		s.idx++
	}
}

type txdeeDecryptStream struct {
	code    []byte
	keyByte byte
	idx     int
}

func (s *txdeeDecryptStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] - s.code[s.idx%len(s.code)] - byte(s.idx+1) - s.keyByte
		s.idx++
	}
}

type txdeStream struct {
	code []byte
	idx  int
}

func (s *txdeStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] + s.code[s.idx%len(s.code)] + byte(s.idx+1)
		s.idx++
	}
}

type txdeDecryptStream struct {
	code []byte
	idx  int
}

func (s *txdeDecryptStream) XORKeyStream(dst, src []byte) {
	for i := 0; i < len(src); i++ {
		dst[i] = src[i] - s.code[s.idx%len(s.code)] - byte(s.idx+1)
		s.idx++
	}
}

type encryptedConn struct {
	reader io.Reader
	writer io.Writer
	conn   net.Conn
}

func (ec *encryptedConn) Read(b []byte) (int, error) {
	return ec.reader.Read(b)
}

func (ec *encryptedConn) Write(b []byte) (int, error) {
	return ec.writer.Write(b)
}

func (ec *encryptedConn) Close() error {
	return ec.conn.Close()
}

func (ec *encryptedConn) LocalAddr() net.Addr {
	return ec.conn.LocalAddr()
}

func (ec *encryptedConn) RemoteAddr() net.Addr {
	return ec.conn.RemoteAddr()
}

func (ec *encryptedConn) SetDeadline(t time.Time) error {
	return ec.conn.SetDeadline(t)
}

func (ec *encryptedConn) SetReadDeadline(t time.Time) error {
	return ec.conn.SetReadDeadline(t)
}

func (ec *encryptedConn) SetWriteDeadline(t time.Time) error {
	return ec.conn.SetWriteDeadline(t)
}

type txdefEncryptedConn struct {
	conn     net.Conn
	code     []byte
	addLen   int
	encIndex int
	readBuf  []byte
	readIdx  int
}

func (ec *txdefEncryptedConn) Read(b []byte) (int, error) {
	if ec.readBuf == nil || ec.readIdx >= len(ec.readBuf) {
		lenBuf := make([]byte, 2)
		_, err := io.ReadFull(ec.conn, lenBuf)
		if err != nil {
			return 0, err
		}
		dataLen := int(lenBuf[0])<<8 | int(lenBuf[1])
		if dataLen < ec.addLen {
			return 0, fmt.Errorf("invalid TXDEF data length: %d", dataLen)
		}

		fullBuf := make([]byte, dataLen)
		_, err = io.ReadFull(ec.conn, fullBuf)
		if err != nil {
			return 0, err
		}

		keyByte := fullBuf[ec.encIndex]
		actualDataLen := dataLen - ec.addLen
		ec.readBuf = make([]byte, actualDataLen)

		for i := 0; i < actualDataLen; i++ {
			ec.readBuf[i] = fullBuf[ec.addLen+i] - ec.code[i%len(ec.code)] - byte(i+1) - keyByte
		}
		ec.readIdx = 0
	}

	n := copy(b, ec.readBuf[ec.readIdx:])
	ec.readIdx += n
	return n, nil
}

func (ec *txdefEncryptedConn) Write(b []byte) (int, error) {
	dataLen := len(b)

	randomBytes := make([]byte, ec.addLen)
	for i := 0; i < ec.addLen; i++ {
		randomBytes[i] = getRandomByte()
	}

	keyByte := randomBytes[ec.encIndex]

	totalLen := ec.addLen + dataLen
	buf := make([]byte, 2+totalLen)

	buf[0] = byte(totalLen >> 8)
	buf[1] = byte(totalLen)

	for i := 0; i < ec.addLen; i++ {
		buf[2+i] = randomBytes[i]
	}

	for i := 0; i < dataLen; i++ {
		buf[2+ec.addLen+i] = b[i] + ec.code[i%len(ec.code)] + byte(i+1) + keyByte
	}

	_, err := ec.conn.Write(buf)
	if err != nil {
		return 0, err
	}

	return dataLen, nil
}

func (ec *txdefEncryptedConn) Close() error {
	return ec.conn.Close()
}

func (ec *txdefEncryptedConn) LocalAddr() net.Addr {
	return ec.conn.LocalAddr()
}

func (ec *txdefEncryptedConn) RemoteAddr() net.Addr {
	return ec.conn.RemoteAddr()
}

func (ec *txdefEncryptedConn) SetDeadline(t time.Time) error {
	return ec.conn.SetDeadline(t)
}

func (ec *txdefEncryptedConn) SetReadDeadline(t time.Time) error {
	return ec.conn.SetReadDeadline(t)
}

func (ec *txdefEncryptedConn) SetWriteDeadline(t time.Time) error {
	return ec.conn.SetWriteDeadline(t)
}

type txdeeEncryptedConn struct {
	conn    net.Conn
	code    []byte
	readBuf []byte
	readIdx int
}

func (ec *txdeeEncryptedConn) Read(b []byte) (int, error) {
	if ec.readBuf == nil || ec.readIdx >= len(ec.readBuf) {
		lenBuf := make([]byte, 2)
		_, err := io.ReadFull(ec.conn, lenBuf)
		if err != nil {
			return 0, err
		}
		dataLen := int(lenBuf[0])<<8 | int(lenBuf[1])
		if dataLen < 4 {
			return 0, fmt.Errorf("invalid TXDEE data length: %d", dataLen)
		}

		fullBuf := make([]byte, dataLen)
		_, err = io.ReadFull(ec.conn, fullBuf)
		if err != nil {
			return 0, err
		}

		keyByte := fullBuf[1]
		actualDataLen := dataLen - 4
		ec.readBuf = make([]byte, actualDataLen)

		for i := 0; i < actualDataLen; i++ {
			ec.readBuf[i] = fullBuf[2+i] - ec.code[i%len(ec.code)] - byte(i+1) - keyByte
		}
		ec.readIdx = 0
	}

	n := copy(b, ec.readBuf[ec.readIdx:])
	ec.readIdx += n
	return n, nil
}

func (ec *txdeeEncryptedConn) Write(b []byte) (int, error) {
	dataLen := len(b)
	keyByte1 := getRandomByte()
	keyByte2 := getRandomByte()
	trailByte1 := getRandomByte()
	trailByte2 := getRandomByte()

	totalLen := 2 + dataLen + 2
	buf := make([]byte, 2+totalLen)

	buf[0] = byte(totalLen >> 8)
	buf[1] = byte(totalLen)

	buf[2] = keyByte1
	buf[3] = keyByte2

	for i := 0; i < dataLen; i++ {
		buf[4+i] = b[i] + ec.code[i%len(ec.code)] + byte(i+1) + keyByte2
	}

	buf[4+dataLen] = trailByte1
	buf[4+dataLen+1] = trailByte2

	_, err := ec.conn.Write(buf)
	if err != nil {
		return 0, err
	}

	return dataLen, nil
}

func (ec *txdeeEncryptedConn) Close() error {
	return ec.conn.Close()
}

func (ec *txdeeEncryptedConn) LocalAddr() net.Addr {
	return ec.conn.LocalAddr()
}

func (ec *txdeeEncryptedConn) RemoteAddr() net.Addr {
	return ec.conn.RemoteAddr()
}

func (ec *txdeeEncryptedConn) SetDeadline(t time.Time) error {
	return ec.conn.SetDeadline(t)
}

func (ec *txdeeEncryptedConn) SetReadDeadline(t time.Time) error {
	return ec.conn.SetReadDeadline(t)
}

func (ec *txdeeEncryptedConn) SetWriteDeadline(t time.Time) error {
	return ec.conn.SetWriteDeadline(t)
}

func createDESStreams(password string, conn net.Conn) (*encryptedConn, error) {
	desKey := make([]byte, 8)
	copy(desKey, []byte(password))
	for i := len(password); i < 8; i++ {
		desKey[i] = 0
	}

	block, err := des.NewCipher(desKey)
	if err != nil {
		return nil, err
	}

	// Generate IV for write (encrypt) direction and send to peer
	ivWrite := make([]byte, des.BlockSize)
	_, err = rand.Read(ivWrite)
	if err != nil {
		return nil, err
	}
	_, err = conn.Write(ivWrite)
	if err != nil {
		return nil, err
	}

	// Read IV for read (decrypt) direction from peer
	ivRead := make([]byte, des.BlockSize)
	_, err = io.ReadFull(conn, ivRead)
	if err != nil {
		return nil, err
	}

	// Separate streams for read and write — each direction has its own keystream
	readStream := cipher.NewCTR(block, ivRead)
	writeStream := cipher.NewCTR(block, ivWrite)

	reader := &cipher.StreamReader{S: readStream, R: conn}
	writer := &cipher.StreamWriter{S: writeStream, W: conn}

	return &encryptedConn{reader: reader, writer: writer, conn: conn}, nil
}

func createTXDEFStreams(password string, conn net.Conn) (*txdefEncryptedConn, error) {
	codeT := password
	if codeT == "" {
		codeT = "topxeq"
	}
	codeBytes := []byte(codeT)

	sumT := int(sumBytes(codeBytes))
	addLen := int((sumT % 5) + 2)
	encIndex := sumT % addLen

	return &txdefEncryptedConn{
		conn:     conn,
		code:     codeBytes,
		addLen:   addLen,
		encIndex: encIndex,
	}, nil
}

func createTXDEEStreams(password string, conn net.Conn) (*txdeeEncryptedConn, error) {
	codeT := password
	if codeT == "" {
		codeT = "topxeq"
	}
	codeBytes := []byte(codeT)

	return &txdeeEncryptedConn{
		conn: conn,
		code: codeBytes,
	}, nil
}

func createTXDEStreams(password string, conn net.Conn) (*encryptedConn, error) {
	codeT := password
	if codeT == "" {
		codeT = "topxeq"
	}
	codeBytes := []byte(codeT)

	encryptStream := &txdeStream{
		code: codeBytes,
		idx:  0,
	}

	decryptStream := &txdeDecryptStream{
		code: codeBytes,
		idx:  0,
	}

	reader := &cipher.StreamReader{S: decryptStream, R: conn}
	writer := &cipher.StreamWriter{S: encryptStream, W: conn}

	return &encryptedConn{reader: reader, writer: writer, conn: conn}, nil
}

type netConn interface {
	Read(b []byte) (n int, err error)
	Write(b []byte) (n int, err error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

func createEncryptedStreams(encryptMethod, password string, conn net.Conn) (netConn, error) {
	switch encryptMethod {
	case "des":
		return createDESStreams(password, conn)
	case "txdef":
		return createTXDEFStreams(password, conn)
	case "txdee":
		return createTXDEEStreams(password, conn)
	case "txde":
		return createTXDEStreams(password, conn)
	default:
		return nil, fmt.Errorf("unsupported encryption method: %s", encryptMethod)
	}
}

func (s *Server) Start() error {
	listener, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return fmt.Errorf("failed to listen: %v", err)
	}
	defer listener.Close()

	s.Addr = listener.Addr().String()
	log(s.Verbose, "Server started on %s", s.Addr)

	if s.ReverseEnabled {
		s.reverseMu.Lock()
		if s.reverseListeners == nil {
			s.reverseListeners = make(map[int]*reverseListener)
		}
		s.reverseMu.Unlock()

		allowStr := "all ports"
		if len(s.ReverseAllowPorts) > 0 {
			var parts []string
			for _, r := range s.ReverseAllowPorts {
				if r.Min == r.Max {
					parts = append(parts, strconv.Itoa(r.Min))
				} else {
					parts = append(parts, fmt.Sprintf("%d-%d", r.Min, r.Max))
				}
			}
			allowStr = strings.Join(parts, ",")
		}
		bindStr := s.ReverseBind
		if bindStr == "" {
			bindStr = "all interfaces"
		}
		ipAllowStr := "all sources"
		if len(s.ReverseAllowIPs) > 0 {
			ipAllowStr = fmt.Sprintf("%d source filter(s)", len(s.ReverseAllowIPs))
		}
		log(s.Verbose, "Reverse tunnels enabled (bind: %s, allow ports: %s, allow sources: %s)", bindStr, allowStr, ipAllowStr)
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			log(s.Verbose, "Accept error: %v", err)
			continue
		}

		go s.handleConnection(conn)
	}
}

func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	encryptedConn, err := createEncryptedStreams(s.EncryptMethod, s.Password, conn)
	if err != nil {
		log(s.Verbose, "Failed to create encrypted streams: %v", err)
		return
	}

	buf := make([]byte, 256)
	n, err := encryptedConn.Read(buf)
	if err != nil {
		log(s.Verbose, "Read error: %v", err)
		return
	}

	// 'G' (0x47) is the first byte of the reverse tunnel handshake ("GCR1");
	// SOCKS5 always starts with 0x05. Anything else falls through to the
	// SOCKS5 checks below and is rejected as before.
	if n >= 1 && buf[0] == 'G' {
		s.handleReverseConnection(encryptedConn, buf[:n])
		return
	}

	if n < 3 {
		log(s.Verbose, "Invalid SOCKS5 request")
		return
	}

	if buf[0] != 0x05 {
		log(s.Verbose, "Unsupported SOCKS version: %d", buf[0])
		return
	}

	nMethods := buf[1]
	if n < int(2+nMethods) {
		log(s.Verbose, "Invalid SOCKS5 method count")
		return
	}

	encryptedConn.Write([]byte{0x05, 0x00})

	n, err = encryptedConn.Read(buf)
	if err != nil {
		log(s.Verbose, "Read error: %v", err)
		return
	}

	if n < 4 {
		log(s.Verbose, "Invalid SOCKS5 request")
		return
	}

	if buf[0] != 0x05 || buf[1] != 0x01 {
		log(s.Verbose, "Unsupported SOCKS5 command: %d", buf[1])
		return
	}

	var targetAddr string
	switch buf[3] {
	case 0x01:
		if n < 10 {
			log(s.Verbose, "Invalid IPv4 address")
			return
		}
		targetAddr = fmt.Sprintf("%d.%d.%d.%d:%d", buf[4], buf[5], buf[6], buf[7], uint16(buf[8])<<8|uint16(buf[9]))
	case 0x03:
		if n < 7 {
			log(s.Verbose, "Invalid domain name")
			return
		}
		domainLen := buf[4]
		if n < int(5+domainLen+2) {
			log(s.Verbose, "Invalid domain name length")
			return
		}
		domain := string(buf[5 : 5+domainLen])
		port := uint16(buf[5+domainLen])<<8 | uint16(buf[5+domainLen+1])
		targetAddr = fmt.Sprintf("%s:%d", domain, port)
	case 0x04:
		if n < 22 {
			log(s.Verbose, "Invalid IPv6 address")
			return
		}
		ip := net.IP(buf[4:20])
		port := uint16(buf[20])<<8 | uint16(buf[21])
		targetAddr = fmt.Sprintf("[%s]:%d", ip.String(), port)
	default:
		log(s.Verbose, "Unsupported address type: %d", buf[3])
		return
	}

	// Bounded dial: an unreachable target (e.g. GFW-blocked 8.8.8.8:53 from a
	// mainland exit) must eventually produce a SOCKS5 failure reply instead of
	// hanging the client forever.
	remoteConn, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		log(s.Verbose, "Failed to connect to %s: %v", targetAddr, err)
		encryptedConn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
		return
	}
	defer remoteConn.Close()

	encryptedConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	go io.Copy(remoteConn, encryptedConn)
	io.Copy(encryptedConn, remoteConn)
}

func (c *Client) Start() error {
	listener, err := net.Listen("tcp", c.LocalAddr)
	if err != nil {
		return fmt.Errorf("failed to listen: %v", err)
	}
	defer listener.Close()

	c.LocalAddr = listener.Addr().String()
	log(c.Verbose, "Client started on %s", c.LocalAddr)

	// Reverse tunnels run on their own long-lived control connection and are
	// independent of the per-connection SOCKS forwarding above.
	if len(c.ReverseMappings) > 0 {
		log(c.Verbose, "Reverse tunnels enabled with %d mapping(s)", len(c.ReverseMappings))
		go c.runReverse()
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			log(c.Verbose, "Accept error: %v", err)
			continue
		}

		go c.handleConnection(conn)
	}
}

func (c *Client) handleConnection(conn net.Conn) {
	defer conn.Close()

	serverConn, err := net.DialTimeout("tcp", c.ServerAddr, 10*time.Second)
	if err != nil {
		log(c.Verbose, "Failed to connect to server: %v", err)
		return
	}
	defer serverConn.Close()

	encryptedConn, err := createEncryptedStreams(c.EncryptMethod, c.Password, serverConn)
	if err != nil {
		log(c.Verbose, "Failed to create encrypted streams: %v", err)
		return
	}

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		log(c.Verbose, "Read error: %v", err)
		return
	}

	_, err = encryptedConn.Write(buf[:n])
	if err != nil {
		log(c.Verbose, "Write error: %v", err)
		return
	}

	n, err = encryptedConn.Read(buf)
	if err != nil {
		log(c.Verbose, "Read error: %v", err)
		return
	}

	_, err = conn.Write(buf[:n])
	if err != nil {
		log(c.Verbose, "Write error: %v", err)
		return
	}

	n, err = conn.Read(buf)
	if err != nil {
		log(c.Verbose, "Read error: %v", err)
		return
	}

	_, err = encryptedConn.Write(buf[:n])
	if err != nil {
		log(c.Verbose, "Write error: %v", err)
		return
	}

	n, err = encryptedConn.Read(buf)
	if err != nil {
		log(c.Verbose, "Read error: %v", err)
		return
	}

	_, err = conn.Write(buf[:n])
	if err != nil {
		log(c.Verbose, "Write error: %v", err)
		return
	}

	go io.Copy(encryptedConn, conn)
	io.Copy(conn, encryptedConn)
}

// ---------------------------------------------------------------------------
// Reverse tunnels
//
// The client keeps one long-lived encrypted control connection to the server
// (identified by the "GCR1" handshake, so the SOCKS5 path is unaffected).
// Multiple reverse listeners on the server are multiplexed over that single
// connection with the frame format below:
//
//	[ type:1 ][ connID:4 (big endian) ][ len:2 (big endian) ][ payload ]
//
// A connection accepted on a server-side listener is relayed to the client
// with an OPEN frame; the client dials its configured local target and both
// sides pump DATA frames until one of them sends CLOSE. The client reconnects
// forever with capped backoff and re-registers every mapping after each
// reconnect; listeners whose client went offline stay bound (WAITING) and
// park incoming connections briefly so a reconnecting client picks them up.
// ---------------------------------------------------------------------------

const (
	reverseMagicRequest = "GCR1"
	reverseMagicAccept  = "GCOK"
	reverseMagicReject  = "GCNO"

	frameREG     = 0x01 // client -> server: register a reverse listener
	frameREGACK  = 0x02 // server -> client: registration result
	frameUNREG   = 0x03 // client -> server: remove a reverse listener
	frameOPEN    = 0x04 // server -> client: new connection on a listener
	frameOPENACK = 0x05 // client -> server: local dial succeeded/failed
	frameDATA    = 0x06 // both: session payload
	frameCLOSE   = 0x07 // both: close session
	framePING    = 0x08 // client -> server: heartbeat
	framePONG    = 0x09 // server -> client: heartbeat reply

	regAckOK   = 0
	regAckFail = 1

	maxFramePayload         = 16384
	reverseDataQueue        = 8 // buffered chunks per session
	reversePingInterval     = 20 * time.Second
	reverseReadDeadline     = 75 * time.Second
	reverseDialTimeout      = 10 * time.Second
	reverseBackoffMax       = 30 * time.Second
	reverseRegRetryInterval = 30 * time.Second
	reverseTakeoverStale    = 30 * time.Second
	reversePendingTTL       = 10 * time.Second
	reversePendingCap       = 16
)

var errReverseDisabled = errors.New("reverse tunnels are not enabled on the server (start the server with -reverse)")

type muxFrame struct {
	Type    byte
	ConnID  uint32
	Payload []byte
}

func writeFrame(w io.Writer, f muxFrame) error {
	if len(f.Payload) > 0xFFFF {
		return fmt.Errorf("frame payload too large: %d", len(f.Payload))
	}
	buf := make([]byte, 7+len(f.Payload))
	buf[0] = f.Type
	buf[1] = byte(f.ConnID >> 24)
	buf[2] = byte(f.ConnID >> 16)
	buf[3] = byte(f.ConnID >> 8)
	buf[4] = byte(f.ConnID)
	buf[5] = byte(len(f.Payload) >> 8)
	buf[6] = byte(len(f.Payload))
	copy(buf[7:], f.Payload)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (muxFrame, error) {
	hdr := make([]byte, 7)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return muxFrame{}, err
	}
	f := muxFrame{
		Type:   hdr[0],
		ConnID: uint32(hdr[1])<<24 | uint32(hdr[2])<<16 | uint32(hdr[3])<<8 | uint32(hdr[4]),
	}
	n := int(hdr[5])<<8 | int(hdr[6])
	if n > 0 {
		f.Payload = make([]byte, n)
		if _, err := io.ReadFull(r, f.Payload); err != nil {
			return muxFrame{}, err
		}
	}
	return f, nil
}

// PortRange is an inclusive range of ports accepted by -reverse-allow.
type PortRange struct {
	Min int
	Max int
}

// ParsePortRanges parses a comma-separated list of ports and ranges,
// e.g. "13389,10022,20000-20100". An empty spec means "no restriction".
func ParsePortRanges(spec string) ([]PortRange, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []PortRange
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "-"); idx >= 0 {
			minV, err1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
			maxV, err2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			if minV < 1 || maxV > 65535 || minV > maxV {
				return nil, fmt.Errorf("invalid port range: %s", part)
			}
			out = append(out, PortRange{Min: minV, Max: maxV})
		} else {
			v, err := strconv.Atoi(part)
			if err != nil || v < 1 || v > 65535 {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			out = append(out, PortRange{Min: v, Max: v})
		}
	}
	return out, nil
}

func portAllowed(ranges []PortRange, port int) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if port >= r.Min && port <= r.Max {
			return true
		}
	}
	return false
}

// IPRange is an inclusive source-IP range accepted by -reverse-allow-ip.
type IPRange struct {
	Start net.IP
	End   net.IP
}

// ParseIPRanges parses a comma-separated list of single IPs, CIDR networks and
// inclusive dash ranges, e.g. "192.168.1.5,10.0.0.0/8,172.16.0.10-172.16.0.20".
// An empty spec means "no restriction".
func ParseIPRanges(spec string) ([]IPRange, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []IPRange
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "/") {
			_, ipNet, err := net.ParseCIDR(part)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR: %s", part)
			}
			out = append(out, IPRange{Start: ipNet.IP, End: cidrEnd(ipNet)})
			continue
		}
		if idx := strings.Index(part, "-"); idx > 0 {
			startIP := net.ParseIP(strings.TrimSpace(part[:idx]))
			endIP := net.ParseIP(strings.TrimSpace(part[idx+1:]))
			if startIP == nil || endIP == nil {
				return nil, fmt.Errorf("invalid IP range: %s", part)
			}
			if bytes.Compare(startIP.To16(), endIP.To16()) > 0 {
				return nil, fmt.Errorf("IP range start after end: %s", part)
			}
			out = append(out, IPRange{Start: startIP, End: endIP})
			continue
		}
		ip := net.ParseIP(part)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP: %s", part)
		}
		out = append(out, IPRange{Start: ip, End: ip})
	}
	return out, nil
}

// cidrEnd returns the last address of the network (the broadcast address).
func cidrEnd(ipNet *net.IPNet) net.IP {
	end := make(net.IP, len(ipNet.IP))
	for i := range ipNet.Mask {
		end[i] = ipNet.IP[i] | ^ipNet.Mask[i]
	}
	return end
}

// ipAllowed reports whether ip is covered by the ranges; an empty list allows
// every source.
func ipAllowed(ranges []IPRange, ip net.IP) bool {
	if len(ranges) == 0 {
		return true
	}
	x := ip.To16()
	if x == nil {
		return false
	}
	for _, r := range ranges {
		if bytes.Compare(r.Start.To16(), x) <= 0 && bytes.Compare(x, r.End.To16()) <= 0 {
			return true
		}
	}
	return false
}

// ReverseMapping describes one reverse tunnel: the server listens on
// ServerPort and forwards to Target on the client's side.
type ReverseMapping struct {
	ServerPort int
	Target     string
}

// ParseReverseMapping parses specs like "13389:3389" (forward to
// 127.0.0.1:3389 on the client) or "13389:192.168.1.8:445".
func ParseReverseMapping(spec string) (ReverseMapping, error) {
	parts := strings.Split(spec, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return ReverseMapping{}, fmt.Errorf("expected serverPort:localPort or serverPort:localHost:localPort")
	}
	port, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || port < 1 || port > 65535 {
		return ReverseMapping{}, fmt.Errorf("invalid server port %q", parts[0])
	}
	var target string
	if len(parts) == 2 {
		lport, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || lport < 1 || lport > 65535 {
			return ReverseMapping{}, fmt.Errorf("invalid local port %q", parts[1])
		}
		target = net.JoinHostPort("127.0.0.1", strconv.Itoa(lport))
	} else {
		host := strings.TrimSpace(parts[1])
		lport, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if err != nil || host == "" || lport < 1 || lport > 65535 {
			return ReverseMapping{}, fmt.Errorf("invalid local target %q", spec)
		}
		target = net.JoinHostPort(host, strconv.Itoa(lport))
	}
	return ReverseMapping{ServerPort: port, Target: target}, nil
}

func buildRegPayload(port int, target string) []byte {
	t := []byte(target)
	buf := make([]byte, 4+len(t))
	buf[0] = byte(port >> 8)
	buf[1] = byte(port)
	buf[2] = byte(len(t) >> 8)
	buf[3] = byte(len(t))
	copy(buf[4:], t)
	return buf
}

func parseRegPayload(payload []byte) (int, string, error) {
	if len(payload) < 4 {
		return 0, "", errors.New("malformed REG payload")
	}
	port := int(payload[0])<<8 | int(payload[1])
	tLen := int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+tLen {
		return 0, "", errors.New("malformed REG payload")
	}
	target := string(payload[4 : 4+tLen])
	if _, _, err := net.SplitHostPort(target); err != nil {
		return 0, "", fmt.Errorf("invalid target %q", target)
	}
	if port < 1 || port > 65535 {
		return 0, "", errors.New("invalid port")
	}
	return port, target, nil
}

func buildRegAckPayload(port int, ok bool, reason string) []byte {
	status := byte(regAckFail)
	if ok {
		status = regAckOK
	}
	r := []byte(reason)
	buf := make([]byte, 5+len(r))
	buf[0] = byte(port >> 8)
	buf[1] = byte(port)
	buf[2] = status
	buf[3] = byte(len(r) >> 8)
	buf[4] = byte(len(r))
	copy(buf[5:], r)
	return buf
}

// muxSession is one relayed connection over the control channel.
type muxSession struct {
	connID    uint32
	peer      netConn // accepted (server) or dialed (client) local connection
	dataCh    chan []byte
	ackCh     chan bool
	done      chan struct{}
	closeOnce sync.Once
}

func (s *muxSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.peer.Close()
	})
}

// reverseMuxConn is one side of the multiplexed control connection.
type reverseMuxConn struct {
	conn    netConn
	side    string
	verbose bool

	writeMu   sync.Mutex
	mu        sync.Mutex
	sessions  map[uint32]*muxSession
	idMu      sync.Mutex
	nextID    uint32
	lastAct   atomic.Int64
	done      chan struct{}
	closeOnce sync.Once

	// Client side only: waiters for REGACK replies, keyed by requested port.
	regMu      sync.Mutex
	regWaiters map[int]chan regResult
}

type regResult struct {
	ok     bool
	reason string
}

func newReverseMuxConn(conn netConn, side string, verbose bool) *reverseMuxConn {
	return &reverseMuxConn{
		conn:       conn,
		side:       side,
		verbose:    verbose,
		sessions:   make(map[uint32]*muxSession),
		done:       make(chan struct{}),
		regWaiters: make(map[int]chan regResult),
	}
}

func (m *reverseMuxConn) writeFrame(f muxFrame) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	return writeFrame(m.conn, f)
}

func (m *reverseMuxConn) close() {
	m.closeOnce.Do(func() {
		close(m.done)
		m.conn.Close()
	})
}

func (m *reverseMuxConn) touch() {
	m.lastAct.Store(time.Now().UnixNano())
}

// stale reports whether no inbound frame arrived within d.
func (m *reverseMuxConn) stale(d time.Duration) bool {
	return time.Since(time.Unix(0, m.lastAct.Load())) > d
}

func (m *reverseMuxConn) allocID() uint32 {
	m.idMu.Lock()
	defer m.idMu.Unlock()
	m.nextID++
	return m.nextID
}

func (m *reverseMuxConn) addSession(s *muxSession) {
	m.mu.Lock()
	m.sessions[s.connID] = s
	m.mu.Unlock()
}

func (m *reverseMuxConn) removeSession(id uint32) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *reverseMuxConn) getSession(id uint32) *muxSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

func (m *reverseMuxConn) closeAllSessions() {
	m.mu.Lock()
	sessions := make([]*muxSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.sessions = make(map[uint32]*muxSession)
	m.mu.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

// routeData delivers an inbound DATA payload toward the session's local peer.
// The channel decouples the shared read loop from slow peers; a stalled peer
// eventually applies backpressure to the whole control connection, which is
// acceptable for the low-bandwidth services (RDP, SSH) this targets.
func (m *reverseMuxConn) routeData(f muxFrame) {
	s := m.getSession(f.ConnID)
	if s == nil {
		log(m.verbose, "%s: data for unknown session %d dropped", m.side, f.ConnID)
		return
	}
	select {
	case s.dataCh <- f.Payload:
	case <-s.done:
	case <-m.done:
	}
}

// pumpOut reads from the session's local peer and emits DATA frames.
func (m *reverseMuxConn) pumpOut(s *muxSession) {
	buf := make([]byte, maxFramePayload)
	for {
		n, err := s.peer.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if werr := m.writeFrame(muxFrame{Type: frameDATA, ConnID: s.connID, Payload: chunk}); werr != nil {
				s.close()
				m.removeSession(s.connID)
				return
			}
		}
		if err != nil {
			s.close()
			m.writeFrame(muxFrame{Type: frameCLOSE, ConnID: s.connID})
			m.removeSession(s.connID)
			return
		}
	}
}

// pumpIn writes inbound frames to the session's local peer.
func (m *reverseMuxConn) pumpIn(s *muxSession) {
	for {
		select {
		case b := <-s.dataCh:
			if _, err := s.peer.Write(b); err != nil {
				s.close()
				m.writeFrame(muxFrame{Type: frameCLOSE, ConnID: s.connID})
				m.removeSession(s.connID)
				return
			}
		case <-s.done:
			return
		case <-m.done:
			return
		}
	}
}

// routeOpenAck resolves the pending OPENACK wait on the server side.
func (m *reverseMuxConn) routeOpenAck(f muxFrame) {
	s := m.getSession(f.ConnID)
	if s == nil {
		return
	}
	ok := len(f.Payload) > 0 && f.Payload[0] == regAckOK
	select {
	case s.ackCh <- ok:
	default:
	}
}

// routeRegAck resolves a pending registration on the client side.
func (m *reverseMuxConn) routeRegAck(f muxFrame) {
	if len(f.Payload) < 3 {
		return
	}
	port := int(f.Payload[0])<<8 | int(f.Payload[1])
	ok := f.Payload[2] == regAckOK
	var reason string
	if len(f.Payload) >= 5 {
		rl := int(f.Payload[3])<<8 | int(f.Payload[4])
		if len(f.Payload) >= 5+rl {
			reason = string(f.Payload[5 : 5+rl])
		}
	}
	m.regMu.Lock()
	ch, exists := m.regWaiters[port]
	if exists {
		delete(m.regWaiters, port)
	}
	m.regMu.Unlock()
	if exists {
		select {
		case ch <- regResult{ok: ok, reason: reason}:
		default:
		}
	}
}

// reverseListener is a server-side listener created on behalf of a client.
type reverseListener struct {
	port   int
	ln     net.Listener
	target string // client-side target, for logging

	mu      sync.Mutex
	owner   *reverseMuxConn // nil while the client is offline (WAITING)
	pending []pendingConn
}

type pendingConn struct {
	conn net.Conn
	at   time.Time
}

func (s *Server) handleReverseConnection(conn netConn, first []byte) {
	if s.reverseListeners == nil {
		s.reverseMu.Lock()
		if s.reverseListeners == nil {
			s.reverseListeners = make(map[int]*reverseListener)
		}
		s.reverseMu.Unlock()
	}

	// Handshake: 4-byte magic + 2-byte token length + token, all inside the
	// encrypted channel. The client never pipelines frames before the reply,
	// so the handshake is self-contained.
	hs := make([]byte, 0, 64)
	hs = append(hs, first...)
	for len(hs) < 6 {
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		hs = append(hs, buf[:n]...)
	}
	if string(hs[:4]) != reverseMagicRequest {
		log(s.Verbose, "Invalid reverse handshake magic")
		return
	}
	tokenLen := int(hs[4])<<8 | int(hs[5])
	for len(hs) < 6+tokenLen {
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		hs = append(hs, buf[:n]...)
	}
	token := string(hs[6 : 6+tokenLen])

	if !s.ReverseEnabled {
		conn.Write([]byte(reverseMagicReject))
		log(s.Verbose, "Rejected reverse handshake: reverse tunnels are not enabled")
		return
	}
	if s.ReversePassword != "" && token != s.ReversePassword {
		conn.Write([]byte(reverseMagicReject))
		log(s.Verbose, "Rejected reverse handshake: wrong reverse password")
		return
	}
	if _, err := conn.Write([]byte(reverseMagicAccept)); err != nil {
		return
	}

	mc := newReverseMuxConn(conn, "server", s.Verbose)
	mc.touch()
	defer s.reverseConnCleanup(mc)
	log(s.Verbose, "Reverse control connection established")

	for {
		conn.SetReadDeadline(time.Now().Add(reverseReadDeadline))
		f, err := readFrame(conn)
		if err != nil {
			log(s.Verbose, "Reverse control connection closed: %v", err)
			return
		}
		mc.touch()
		switch f.Type {
		case frameREG:
			s.handleReverseREG(mc, f)
		case frameUNREG:
			s.handleReverseUNREG(mc, f)
		case frameOPENACK:
			mc.routeOpenAck(f)
		case frameDATA:
			mc.routeData(f)
		case frameCLOSE:
			if sess := mc.getSession(f.ConnID); sess != nil {
				sess.close()
				mc.removeSession(f.ConnID)
			}
		case framePING:
			mc.writeFrame(muxFrame{Type: framePONG, ConnID: f.ConnID})
		default:
			log(s.Verbose, "Unknown reverse frame type %d from client", f.Type)
		}
	}
}

func (s *Server) handleReverseREG(mc *reverseMuxConn, f muxFrame) {
	port, target, err := parseRegPayload(f.Payload)
	ack := func(ok bool, reason string) {
		mc.writeFrame(muxFrame{Type: frameREGACK, ConnID: 0, Payload: buildRegAckPayload(port, ok, reason)})
	}
	if err != nil {
		log(s.Verbose, "Reverse REG rejected: %v", err)
		ack(false, err.Error())
		return
	}
	if !portAllowed(s.ReverseAllowPorts, port) {
		log(s.Verbose, "Reverse REG rejected: port %d is not in the allow list", port)
		ack(false, "port not allowed")
		return
	}

	s.reverseMu.Lock()
	defer s.reverseMu.Unlock()

	l, exists := s.reverseListeners[port]
	if !exists {
		bindAddr := net.JoinHostPort(s.ReverseBind, strconv.Itoa(port))
		ln, err := net.Listen("tcp", bindAddr)
		if err != nil {
			log(s.Verbose, "Reverse REG failed: listen on %s: %v", bindAddr, err)
			ack(false, fmt.Sprintf("listen on %s failed: %v", bindAddr, err))
			return
		}
		l = &reverseListener{port: port, ln: ln, target: target, owner: mc}
		s.reverseListeners[port] = l
		ack(true, "")
		go s.reverseAcceptLoop(l)
		log(s.Verbose, "Reverse listener opened on %s -> client %s", bindAddr, target)
		return
	}

	l.mu.Lock()
	owner := l.owner
	if owner != nil {
		// A closed or stale owner (heartbeat missed) counts as dead so a
		// reconnecting client can take the port over immediately.
		select {
		case <-owner.done:
			owner = nil
		default:
		}
		if owner != nil && owner.stale(reverseTakeoverStale) {
			owner = nil
		}
	}
	if owner == mc {
		l.target = target
		l.mu.Unlock()
		ack(true, "")
		return
	}
	if owner != nil {
		l.mu.Unlock()
		log(s.Verbose, "Reverse REG rejected: port %d already in use", port)
		ack(false, "port in use")
		return
	}
	// Take the listener over from a dead client; connections that arrived
	// while it was offline are flushed into fresh sessions. REGACK goes out
	// first so the client sees a deterministic frame order.
	l.owner = mc
	l.target = target
	pending := l.pending
	l.pending = nil
	l.mu.Unlock()
	ack(true, "")
	log(s.Verbose, "Reverse listener :%d taken over by a reconnecting client", port)
	for _, p := range pending {
		if time.Since(p.at) <= reversePendingTTL {
			go s.handleAccepted(l, mc, p.conn)
		} else {
			p.conn.Close()
		}
	}
}

func (s *Server) handleReverseUNREG(mc *reverseMuxConn, f muxFrame) {
	if len(f.Payload) < 2 {
		return
	}
	port := int(f.Payload[0])<<8 | int(f.Payload[1])

	s.reverseMu.Lock()
	defer s.reverseMu.Unlock()
	l, exists := s.reverseListeners[port]
	if !exists {
		return
	}
	l.mu.Lock()
	if l.owner != mc {
		l.mu.Unlock()
		return
	}
	l.owner = nil
	pending := l.pending
	l.pending = nil
	l.mu.Unlock()

	l.ln.Close()
	delete(s.reverseListeners, port)
	for _, p := range pending {
		p.conn.Close()
	}
	log(s.Verbose, "Reverse listener :%d unregistered", port)
}

func (s *Server) reverseAcceptLoop(l *reverseListener) {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return // listener closed via UNREG or process exit
		}
		// Source IP allow list: empty means accept everything.
		if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok && !ipAllowed(s.ReverseAllowIPs, tcpAddr.IP) {
			log(s.Verbose, "Reverse listener :%d rejected connection from %s (not in the IP allow list)", l.port, tcpAddr.String())
			c.Close()
			continue
		}
		l.mu.Lock()
		if l.owner == nil {
			// Client offline (WAITING): park the connection briefly in case
			// the client reconnects, then give up on it.
			var dropped net.Conn
			if len(l.pending) >= reversePendingCap {
				dropped = l.pending[0].conn
				l.pending = l.pending[1:]
			}
			l.pending = append(l.pending, pendingConn{conn: c, at: time.Now()})
			l.mu.Unlock()
			if dropped != nil {
				dropped.Close()
			}
			go func() {
				time.Sleep(reversePendingTTL)
				l.mu.Lock()
				found := false
				for i, p := range l.pending {
					if p.conn == c {
						l.pending = append(l.pending[:i], l.pending[i+1:]...)
						found = true
						break
					}
				}
				l.mu.Unlock()
				if found {
					c.Close()
				}
			}()
			continue
		}
		owner := l.owner
		l.mu.Unlock()
		go s.handleAccepted(l, owner, c)
	}
}

// handleAccepted relays one connection taken from a reverse listener to the
// client over the control connection.
func (s *Server) handleAccepted(l *reverseListener, mc *reverseMuxConn, c net.Conn) {
	connID := mc.allocID()
	sess := &muxSession{
		connID: connID,
		peer:   c,
		dataCh: make(chan []byte, reverseDataQueue),
		ackCh:  make(chan bool, 1),
		done:   make(chan struct{}),
	}
	mc.addSession(sess)
	go mc.pumpIn(sess)

	portBuf := []byte{byte(l.port >> 8), byte(l.port)}
	if err := mc.writeFrame(muxFrame{Type: frameOPEN, ConnID: connID, Payload: portBuf}); err != nil {
		sess.close()
		mc.removeSession(connID)
		return
	}
	go mc.pumpOut(sess)

	// Wait for the client to confirm it reached its local service; if it
	// fails or stays silent, drop the accepted connection.
	select {
	case ok := <-sess.ackCh:
		if !ok {
			log(s.Verbose, "Reverse session %d: client could not reach %s", connID, l.target)
			sess.close()
			mc.removeSession(connID)
		} else {
			log(s.Verbose, "Reverse session %d opened: %s -> client %s", connID, c.RemoteAddr(), l.target)
		}
	case <-time.After(reverseDialTimeout):
		sess.close()
		mc.removeSession(connID)
	case <-mc.done:
		sess.close()
	}
}

func (s *Server) reverseConnCleanup(mc *reverseMuxConn) {
	mc.closeAllSessions()
	mc.close()
	s.reverseMu.Lock()
	for _, l := range s.reverseListeners {
		l.mu.Lock()
		if l.owner == mc {
			l.owner = nil // listener stays bound in WAITING state
		}
		l.mu.Unlock()
	}
	s.reverseMu.Unlock()
	log(s.Verbose, "Reverse control connection cleaned up; owned listeners waiting for reconnect")
}

// runReverse keeps the reverse control connection alive forever: dial,
// handshake, (re)register every mapping, serve until the connection breaks,
// then retry with capped backoff. The only thing that stops this loop is the
// process itself exiting.
func (c *Client) runReverse() {
	backoff := time.Second
	for {
		start := time.Now()
		err := c.runReverseSession()
		if err != nil {
			if errors.Is(err, errReverseDisabled) {
				fmt.Printf("[%s] goconnectit: %v (will keep retrying)\n",
					time.Now().Format("2006-01-02 15:04:05"), err)
			} else {
				log(c.Verbose, "Reverse tunnel disconnected: %v", err)
			}
		}
		// A session that lived a while means the server was reachable; start
		// over with a short retry interval.
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		log(c.Verbose, "Reverse tunnel reconnecting in %v", backoff)
		time.Sleep(backoff)
		backoff *= 2
		if backoff > reverseBackoffMax {
			backoff = reverseBackoffMax
		}
	}
}

func (c *Client) runReverseSession() error {
	serverConn, err := net.DialTimeout("tcp", c.ServerAddr, reverseDialTimeout)
	if err != nil {
		return fmt.Errorf("dial server: %w", err)
	}
	defer serverConn.Close()

	encConn, err := createEncryptedStreams(c.EncryptMethod, c.Password, serverConn)
	if err != nil {
		return fmt.Errorf("create encrypted streams: %w", err)
	}

	// Handshake: magic + optional reverse password token.
	token := []byte(c.ReversePassword)
	hs := make([]byte, 0, len(reverseMagicRequest)+2+len(token))
	hs = append(hs, reverseMagicRequest...)
	hs = append(hs, byte(len(token)>>8), byte(len(token)))
	hs = append(hs, token...)
	if _, err := encConn.Write(hs); err != nil {
		return fmt.Errorf("send reverse handshake: %w", err)
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(encConn, reply); err != nil {
		return fmt.Errorf("read reverse handshake reply: %w", err)
	}
	switch string(reply) {
	case reverseMagicAccept:
		// ready
	case reverseMagicReject:
		return errReverseDisabled
	default:
		return fmt.Errorf("unexpected reverse handshake reply %q", string(reply))
	}

	log(c.Verbose, "Reverse control connection established to %s", c.ServerAddr)

	mc := newReverseMuxConn(encConn, "client", c.Verbose)
	defer mc.close()
	defer mc.closeAllSessions()

	// Heartbeat: keeps NAT mappings alive; the read deadline below detects a
	// half-open connection whose breakage TCP itself never reports.
	pingStop := make(chan struct{})
	defer close(pingStop)
	go func() {
		ticker := time.NewTicker(reversePingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := mc.writeFrame(muxFrame{Type: framePING}); err != nil {
					mc.close()
					return
				}
			case <-pingStop:
				return
			}
		}
	}()

	// Registration and retry loop. Rejected registrations (port conflicts,
	// allow list misses) are retried periodically until they succeed or the
	// control connection drops; everything is replayed on reconnect anyway.
	go func() {
		var failed []ReverseMapping
		for _, m := range c.ReverseMappings {
			ok, reason, err := c.registerReverse(mc, m)
			if err != nil {
				mc.close()
				return
			}
			if ok {
				log(c.Verbose, "Reverse mapping registered: server :%d -> %s", m.ServerPort, m.Target)
			} else {
				log(c.Verbose, "Reverse mapping rejected (server :%d -> %s): %s, will retry", m.ServerPort, m.Target, reason)
				failed = append(failed, m)
			}
		}
		ticker := time.NewTicker(reverseRegRetryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				for i := 0; i < len(failed); {
					m := failed[i]
					ok, reason, err := c.registerReverse(mc, m)
					if err != nil {
						mc.close()
						return
					}
					if ok {
						log(c.Verbose, "Reverse mapping registered after retry: server :%d -> %s", m.ServerPort, m.Target)
						failed = append(failed[:i], failed[i+1:]...)
					} else {
						log(c.Verbose, "Reverse mapping still rejected (server :%d -> %s): %s", m.ServerPort, m.Target, reason)
						i++
					}
				}
			case <-mc.done:
				return
			}
		}
	}()

	for {
		encConn.SetReadDeadline(time.Now().Add(reverseReadDeadline))
		f, err := readFrame(encConn)
		if err != nil {
			return fmt.Errorf("reverse control connection lost: %w", err)
		}
		mc.touch()
		switch f.Type {
		case frameOPEN:
			c.handleReverseOPEN(mc, f)
		case frameDATA:
			mc.routeData(f)
		case frameCLOSE:
			if sess := mc.getSession(f.ConnID); sess != nil {
				sess.close()
				mc.removeSession(f.ConnID)
			}
		case frameREGACK:
			mc.routeRegAck(f)
		case framePONG:
			// liveness only
		default:
			log(c.Verbose, "Unknown reverse frame type %d from server", f.Type)
		}
	}
}

func (c *Client) registerReverse(mc *reverseMuxConn, m ReverseMapping) (bool, string, error) {
	ch := make(chan regResult, 1)
	mc.regMu.Lock()
	mc.regWaiters[m.ServerPort] = ch
	mc.regMu.Unlock()

	err := mc.writeFrame(muxFrame{Type: frameREG, ConnID: 0, Payload: buildRegPayload(m.ServerPort, m.Target)})
	if err != nil {
		mc.regMu.Lock()
		delete(mc.regWaiters, m.ServerPort)
		mc.regMu.Unlock()
		return false, "", err
	}
	select {
	case res := <-ch:
		return res.ok, res.reason, nil
	case <-time.After(reverseDialTimeout):
		mc.regMu.Lock()
		delete(mc.regWaiters, m.ServerPort)
		mc.regMu.Unlock()
		return false, "timeout waiting for REGACK", nil
	case <-mc.done:
		return false, "", errors.New("control connection closed")
	}
}

func (c *Client) handleReverseOPEN(mc *reverseMuxConn, f muxFrame) {
	ack := func(ok bool) {
		status := byte(regAckFail)
		if ok {
			status = regAckOK
		}
		mc.writeFrame(muxFrame{Type: frameOPENACK, ConnID: f.ConnID, Payload: []byte{status}})
	}
	if len(f.Payload) < 2 {
		ack(false)
		return
	}
	port := int(f.Payload[0])<<8 | int(f.Payload[1])
	var target string
	for _, m := range c.ReverseMappings {
		if m.ServerPort == port {
			target = m.Target
			break
		}
	}
	if target == "" {
		log(c.Verbose, "Reverse OPEN for unregistered server port %d", port)
		ack(false)
		return
	}
	local, err := net.DialTimeout("tcp", target, reverseDialTimeout)
	if err != nil {
		log(c.Verbose, "Reverse session %d: dial %s failed: %v", f.ConnID, target, err)
		ack(false)
		return
	}
	sess := &muxSession{
		connID: f.ConnID,
		peer:   local,
		dataCh: make(chan []byte, reverseDataQueue),
		ackCh:  make(chan bool, 1),
		done:   make(chan struct{}),
	}
	mc.addSession(sess)
	ack(true)
	go mc.pumpIn(sess)
	go mc.pumpOut(sess)
	log(c.Verbose, "Reverse session %d opened: server :%d -> %s", f.ConnID, port, target)
}

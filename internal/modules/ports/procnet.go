package ports

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ilkerdemirci53/kusabimaru/internal/hostfs"
)

// maxSocketLines bounds how much of /proc/net/* is read (~1M sockets).
const maxSocketLines = 1 << 20

const (
	tcpListen    = 0x0A
	udpUnconnect = 0x07
)

// listener is a socket accepting traffic on the host.
type listener struct {
	Proto   string
	Addr    netip.Addr
	Port    uint16
	Inode   uint64
	Process string
}

type procNetFile struct {
	path  string
	proto string
	state uint64
}

var procNetFiles = []procNetFile{
	{"proc/net/tcp", "tcp", tcpListen},
	{"proc/net/tcp6", "tcp", tcpListen},
	{"proc/net/udp", "udp", udpUnconnect},
	{"proc/net/udp6", "udp", udpUnconnect},
}

// readListeners returns listening TCP sockets and unconnected UDP sockets.
// Missing files (e.g. IPv6 disabled) are skipped.
func readListeners(fsys fs.FS) ([]listener, error) {
	var out []listener
	for _, f := range procNetFiles {
		ls, err := parseProcNet(fsys, f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, ls...)
	}
	return out, nil
}

func parseProcNet(fsys fs.FS, f procNetFile) ([]listener, error) {
	var out []listener
	first := true
	err := hostfs.ScanLines(fsys, f.path, maxSocketLines, func(line string) error {
		if first {
			first = false
			return nil
		}
		if strings.TrimSpace(line) == "" {
			return nil
		}
		l, ok, err := parseSocketLine(line, f)
		if err != nil {
			return err
		}
		if ok {
			out = append(out, l)
		}
		return nil
	})
	return out, err
}

// parseSocketLine parses one row of /proc/net/{tcp,udp}[6]:
//
//	sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode ...
func parseSocketLine(line string, f procNetFile) (listener, bool, error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return listener{}, false, fmt.Errorf("malformed socket line: %d fields", len(fields))
	}
	state, err := strconv.ParseUint(fields[3], 16, 8)
	if err != nil {
		return listener{}, false, fmt.Errorf("malformed socket state %q", fields[3])
	}
	if state != f.state {
		return listener{}, false, nil
	}
	if f.proto == "udp" {
		if _, remPort, err := parseHexEndpoint(fields[2]); err != nil || remPort != 0 {
			return listener{}, false, err
		}
	}
	addr, port, err := parseHexEndpoint(fields[1])
	if err != nil {
		return listener{}, false, err
	}
	inode, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return listener{}, false, fmt.Errorf("malformed inode %q", fields[9])
	}
	return listener{Proto: f.proto, Addr: addr, Port: port, Inode: inode}, true, nil
}

// parseHexEndpoint decodes "0100007F:0016". The kernel prints addresses as
// native-endian 32-bit words (little-endian on amd64/arm64) and ports as
// big-endian hex.
func parseHexEndpoint(s string) (netip.Addr, uint16, error) {
	hexAddr, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("malformed endpoint %q", s)
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("malformed port in %q", s)
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, fmt.Errorf("malformed address in %q", s)
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr.Unmap(), uint16(port), nil
}

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Event types and layout are shared with bpf/edr.bpf.c.
const (
	evFork     = 1
	evExec     = 2
	evExit     = 3
	evRunning  = 4 // already running when the sensor started; File is only a base name
	evFile     = 5
	evConnect  = 6
	evRename   = 7  // or a new hard link
	evRead     = 8  // only files named in secretNames
	evDelete   = 9  // only files named in logNames
	evChmod    = 10 // only for setuid and setgid programs
	evTrace    = 11
	evSocket   = 12 // only sockets that see whole packets
	evTruncate = 13 // only files named in logNames; decode turns it into a file event
	evSymlink  = 14
	evOpen     = 15 // a file event with a longer path, or from a program after chroot(); decode turns it into one

	pathSize    = 1024 + 256
	hdrSize     = 32
	execSize    = hdrSize + 32 + 96 + 256 + 256 + pathSize + 2048 + pathSize
	fileSize    = hdrSize + 16 + 512
	connectSize = hdrSize + 32
	renameSize  = hdrSize + 24 + 2*pathSize
	valueSize   = hdrSize + 8
)

// FileID identifies a file even after it is renamed.
type FileID struct {
	Dev uint32
	Ino uint64
}

type Event struct {
	Type, PID, PPID, UID uint32
	Time                 uint64 // nanoseconds since boot
	Start                uint64 // fork, exec and running: when the process was created

	// exec and running
	Cgroup, File, Interp, Cwd string
	Exe                       string // exec: the path of the program file, without links. Empty if it is too long
	Args                      []string
	Truncated                 bool // the command line was longer than the sensor keeps
	Unlinked                  bool // the program file has no name on any disk

	ID FileID // exec: the program; file: the file

	// file, read, rename, delete and chmod
	Path    string
	From    string // rename: the old path. symlink: what it points to, empty if that is too long
	To      string // symlink: the same as it was given, so it can be relative
	Created bool
	Read    bool   // file: opened for reading as well
	Pipe    bool   // file: a named pipe
	Emptied bool   // file: opened with O_TRUNC, or truncated
	ByCall  bool   // file: truncated, which also happens while it is opened
	Mode    uint32 // chmod: the new mode. rename: modeLink, modeFolder or modeFile

	Target uint32 // trace: the PID of the other process
	Family uint32 // socket
	Proto  uint32 // socket

	Signal uint32 // exit: the signal that ended the process, or 0

	// connect
	Dest netip.AddrPort
	UDP  bool
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func splitArgs(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\x00")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\x00")
}

// joinNames turns "x.php\x00uploads\x00srv\x00" into "/srv/uploads/x.php".
// It returns "" if the path was too long for the kernel side.
func joinNames(b []byte, n uint32) string {
	if uint64(n) > uint64(len(b)) {
		return ""
	}
	if n == 0 {
		return "/"
	}
	names := strings.Split(strings.TrimSuffix(string(b[:n]), "\x00"), "\x00")
	slices.Reverse(names)
	return "/" + strings.Join(names, "/")
}

var eventSize = map[uint32]int{evFork: hdrSize, evExit: hdrSize, evExec: execSize, evRunning: execSize, evFile: fileSize,
	evConnect: connectSize, evRename: renameSize, evRead: fileSize, evDelete: renameSize, evChmod: renameSize, evTrace: valueSize, evSocket: valueSize, evTruncate: renameSize, evSymlink: renameSize, evOpen: renameSize}

// What was renamed, from the mode of the file.
const modeFolder, modeFile, modeLink = 0o040000, 0o100000, 0o120000

// Names that do not tell where a program is: only a number as with fexecve(), or through a folder that can be a link.
var reUnclear = regexp.MustCompile(`^/(proc|dev/fd)/|(^|/)\.\./`)

// opened reads the flags of a file that was opened.
func (e *Event) opened(flags uint32) {
	e.Created, e.Read, e.Pipe = flags&1 != 0, flags&2 != 0, flags&16 != 0
	e.Emptied = flags&4 != 0 && !e.Created // a new file has nothing to lose
	e.Type = evRead
	if flags&8 != 0 {
		e.Type = evFile
	}
}

func decode(b []byte) (Event, error) {
	le := binary.LittleEndian
	if len(b) < hdrSize {
		return Event{}, errors.New("short event")
	}
	e := Event{Type: le.Uint32(b), PID: le.Uint32(b[4:]), PPID: le.Uint32(b[8:]), UID: le.Uint32(b[12:]),
		Time: le.Uint64(b[16:]), Start: le.Uint64(b[24:])}
	if size := eventSize[e.Type]; size == 0 || len(b) != size {
		return Event{}, fmt.Errorf("event of type %d with %d bytes", e.Type, len(b))
	}
	b = b[hdrSize:]
	switch e.Type {
	case evExit:
		e.Signal, e.PPID = e.PPID&0x7f, 0
	case evExec, evRunning:
		total, n := le.Uint32(b), le.Uint32(b[4:])
		if n > 2048 {
			return Event{}, errors.New("bad argument length")
		}
		e.ID = FileID{le.Uint32(b[16:]), le.Uint64(b[8:])}
		e.Unlinked = le.Uint32(b[20:]) != 0
		e.Cwd = joinNames(b[32+608:32+608+pathSize], le.Uint32(b[24:]))
		exeLen := le.Uint32(b[28:])
		b = b[32:]
		e.Cgroup, e.File, e.Interp = cstr(b[:96]), cstr(b[96:352]), cstr(b[352:608])
		e.Args = splitArgs(b[608+pathSize:][:n])
		if exeLen != 0 {
			e.Exe = joinNames(b[608+pathSize+2048:], exeLen)
		}
		if e.Exe != "" && (len(e.Interp) == 255 || reUnclear.MatchString(e.Interp)) {
			if e.File == e.Interp { // no script
				e.File = e.Exe
			}
			e.Interp = e.Exe
		}
		if len(e.File) == 255 { // cut; the arguments of a script hold its whole name
			if i := slices.IndexFunc(e.Args, func(a string) bool { return strings.HasPrefix(a, e.File) }); i > 0 {
				e.File = e.Args[i]
			}
		}
		e.Truncated = total > n
	case evFile, evRead:
		e.ID = FileID{le.Uint32(b[8:]), le.Uint64(b)}
		e.opened(le.Uint32(b[12:]))
		e.Path = cstr(b[16:528])
	case evOpen:
		e.ID = FileID{le.Uint32(b[8:]), le.Uint64(b)}
		e.Path = joinNames(b[24:24+pathSize], le.Uint32(b[12:]))
		e.opened(le.Uint32(b[20:]))
	case evRename:
		e.ID = FileID{le.Uint32(b[8:]), le.Uint64(b)}
		e.From = joinNames(b[24:24+pathSize], le.Uint32(b[12:]))
		e.Path = joinNames(b[24+pathSize:], le.Uint32(b[16:]))
		e.Mode = le.Uint32(b[20:])
	case evDelete, evChmod:
		e.ID = FileID{le.Uint32(b[8:]), le.Uint64(b)}
		e.Path = joinNames(b[24:24+pathSize], le.Uint32(b[12:]))
		e.Mode = le.Uint32(b[20:])
	case evTruncate:
		e.Type, e.Emptied, e.ByCall = evFile, true, true
		e.ID = FileID{le.Uint32(b[8:]), le.Uint64(b)}
		e.Path = joinNames(b[24:24+pathSize], le.Uint32(b[12:]))
	case evSymlink: // From is what the link points to
		e.Path = joinNames(b[24+pathSize:], le.Uint32(b[16:]))
		if n := le.Uint32(b[12:]); n > 0 && n <= pathSize {
			e.To = cstr(b[24 : 24+n])
			e.From = absolute(path.Dir(e.Path), e.To)
		}
	case evTrace:
		e.Target = le.Uint32(b)
	case evSocket:
		e.Family, e.Proto = le.Uint32(b), le.Uint32(b[4:])
	case evConnect:
		e.UDP = le.Uint32(b) == 2
		b = b[4:]
		port := binary.BigEndian.Uint16(b[2:])
		if le.Uint16(b) == 2 { // AF_INET
			e.Dest = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), port)
		} else {
			// Unmap: "::ffff:1.2.3.4" is a connection to 1.2.3.4.
			e.Dest = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port)
		}
	}
	return e, nil
}

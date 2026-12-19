package process_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/common/process"
	"golang.org/x/sys/windows"
)

type cloakLinkHelper struct {
	PID   uint32
	Birth uint64
	TCP   string
	UDP   string
}

func TestCloakLinkSocketHelper(t *testing.T) {
	if os.Getenv("CLOAKLINK_SOCKET_HELPER") != "1" {
		return
	}
	tcp, err := net.Dial("tcp4", os.Getenv("CLOAKLINK_SOCKET_TARGET"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var optionError error
		err := raw.Control(func(fd uintptr) {
			optionError = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		})
		if err != nil {
			return err
		}
		return optionError
	}}
	udp, err := config.ListenPacket(context.Background(), "udp4", os.Getenv("CLOAKLINK_SOCKET_BIND"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(handle)
	var created, exited, system, user windows.Filetime
	if err = windows.GetProcessTimes(handle, &created, &exited, &system, &user); err != nil {
		t.Fatal(err)
	}
	json.NewEncoder(os.Stdout).Encode(cloakLinkHelper{uint32(os.Getpid()), uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime), tcp.LocalAddr().String(), udp.LocalAddr().String()})
	io.Copy(io.Discard, os.Stdin)
}

func TestCloakLinkWindowsAttribution(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(io.Discard, conn) }()
		}
	}()
	searcher, err := process.NewSearcher(process.Config{})
	if err != nil {
		t.Fatal(err)
	}
	var helpers []cloakLinkHelper
	var paths []string
	bind := "0.0.0.0:0"
	for i := 0; i < 2; i++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCloakLinkSocketHelper$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "CLOAKLINK_SOCKET_HELPER=1", "CLOAKLINK_SOCKET_TARGET="+listener.Addr().String(), "CLOAKLINK_SOCKET_BIND="+bind)
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { input.Close(); cmd.Wait() })
		var helper cloakLinkHelper
		if err = json.NewDecoder(bufio.NewReader(output)).Decode(&helper); err != nil {
			t.Fatal(err)
		}
		helpers = append(helpers, helper)
		found, err := process.FindProcessInfo(searcher, context.Background(), "tcp", netip.MustParseAddrPort(helper.TCP), netip.MustParseAddrPort(listener.Addr().String()))
		if err != nil {
			t.Fatal(err)
		}
		if found.ProcessID != helper.PID || found.ProcessBirth != helper.Birth || found.ProcessPath == "" {
			t.Fatalf("wrong TCP identity: %+v expected %+v", found, helper)
		}
		paths = append(paths, found.ProcessPath)
		udp := netip.MustParseAddrPort(helper.UDP)
		source := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), udp.Port())
		found, err = process.FindProcessInfo(searcher, context.Background(), "udp", source, netip.MustParseAddrPort("127.0.0.1:53"))
		if i == 0 {
			if err != nil || found.ProcessID != helper.PID || found.ProcessBirth != helper.Birth {
				t.Fatalf("wrong wildcard UDP identity: %+v %v", found, err)
			}
			bind = helper.UDP
		} else if err == nil {
			t.Fatalf("shared UDP binding was misattributed: %+v", found)
		}
	}
	if helpers[0].PID == helpers[1].PID || paths[0] != paths[1] {
		t.Fatal("test must use distinct processes of the same executable")
	}
}

package ports

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/ilkerdemirci53/kusabimaru/internal/discovery"
)

// fixtureFS returns a fake host root with the /proc/net fixtures from
// testdata and a few processes owning the sockets.
func fixtureFS(t *testing.T) fstest.MapFS {
	t.Helper()
	fsys := fstest.MapFS{}
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := fs.ReadFile(os.DirFS("testdata"), "proc/net/"+f)
		if err != nil {
			t.Fatal(err)
		}
		fsys["proc/net/"+f] = &fstest.MapFile{Data: data}
	}
	addProcess(fsys, "100", "sshd", map[string]string{"0": "/dev/null", "3": "socket:[1001]", "4": "socket:[1004]"})
	addProcess(fsys, "200", "docker-proxy", map[string]string{"5": "socket:[1003]", "6": "socket:[1009]"})
	addProcess(fsys, "300", "dhclient", map[string]string{"7": "socket:[2001]"})
	addProcess(fsys, "400", "k3s-server", map[string]string{"8": "socket:[1006]"})
	return fsys
}

func addProcess(fsys fstest.MapFS, pid, comm string, fds map[string]string) {
	dir := "proc/" + pid
	fsys[dir+"/comm"] = &fstest.MapFile{Data: []byte(comm + "\n")}
	for fd, target := range fds {
		fsys[dir+"/fd/"+fd] = &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte(target)}
	}
}

func withUFW(fsys fstest.MapFS, enabled bool, policy string, rules string) fstest.MapFS {
	conf := "ENABLED=no\n"
	if enabled {
		conf = "ENABLED=yes\nLOGLEVEL=low\n"
	}
	fsys["etc/ufw/ufw.conf"] = &fstest.MapFile{Data: []byte(conf)}
	fsys["etc/default/ufw"] = &fstest.MapFile{Data: []byte(`DEFAULT_INPUT_POLICY="` + policy + `"` + "\n")}
	fsys["etc/ufw/user.rules"] = &fstest.MapFile{Data: []byte("*filter\n" + rules + "COMMIT\n")}
	return fsys
}

// denyFS simulates files only root can read.
type denyFS struct {
	fs.FS
	denied map[string]bool
}

func (d denyFS) Open(name string) (fs.File, error) {
	if d.denied[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

func (d denyFS) ReadLink(name string) (string, error) {
	return fs.ReadLink(d.FS, name)
}

func (d denyFS) Lstat(name string) (fs.FileInfo, error) {
	return fs.Lstat(d.FS, name)
}

type fakeDocker struct {
	containers []discovery.Container
	err        error
}

func (f fakeDocker) Containers(context.Context) ([]discovery.Container, error) {
	return f.containers, f.err
}

type fakeKube struct {
	services  []discovery.Service
	ingresses []discovery.Ingress
}

func (f fakeKube) Services(context.Context) ([]discovery.Service, error)  { return f.services, nil }
func (f fakeKube) Ingresses(context.Context) ([]discovery.Ingress, error) { return f.ingresses, nil }

var errDaemon = errors.New("daemon went away")

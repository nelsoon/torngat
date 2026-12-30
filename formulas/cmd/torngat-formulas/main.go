// torngat-formulas checks and runs the formulas that customers write (#561), for the API and in a
// process of its own without rights: docs/ARCHITECTURE.md.
//
//	torngat-formulas SOCKET             serves the views of the custom constraints
//	torngat-formulas SOCKET conditions  serves that of the conditions of access, and no other
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/nelsoon/torngat/formulas"
	"github.com/nelsoon/torngat/formulas/internal/formula"
	"github.com/nelsoon/torngat/formulas/internal/serve"
	"github.com/nelsoon/torngat/formulas/internal/wire"
)

// memory is where Go begins to work hard at freeing memory: under the 256 MiB at which the kernel
// ends the program.
const memory = 200 << 20

func main() {
	log.SetFlags(0)
	debug.SetMemoryLimit(memory)
	// The end of the program shows no stack, which could hold a word of a formula.
	debug.SetTraceback("none")
	switch args := os.Args[1:]; {
	case len(args) == 1:
		log.Fatal(serveOn(args[0]))
	case len(args) == 2 && args[1] == "conditions":
		log.Fatal(serveConditionsOn(args[0]))
	}
	log.Fatal("usage: torngat-formulas SOCKET [conditions]")
}

func serveOn(path string) error {
	return serveViews(path, formulas.Views, wire.MaxFormulas)
}

func serveConditionsOn(path string) error {
	views, err := formulas.Conditions()
	if err != nil {
		return err
	}
	return serveViews(path, views, wire.MaxConditions)
}

// serveViews serves these views, with at most `most` formulas in a request.
func serveViews(path string, declared fs.FS, most int) error {
	views, err := formula.LoadViews(declared)
	if err != nil {
		return err
	}
	if err := checkDirectory(filepath.Dir(path), os.Geteuid()); err != nil {
		return err
	}
	// One that an earlier run left there.
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	// Who may ask is said by the directory, which gives the socket its group.
	if err := os.Chmod(path, 0o660); err != nil {
		return err
	}
	log.Print("ready")
	s := serve.New(formula.NewEngine(views), formula.Implementation)
	s.MaxFormulas = most
	return s.Serve(l)
}

// checkDirectory refuses a directory that is not as the controller program's unit makes it: the
// user's own, entered by its group, open to nobody else, no link.
func checkDirectory(dir string, user int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	const want = fs.ModeDir | fs.ModeSetgid | 0o750
	if info.Mode() != want {
		return fmt.Errorf("%s is %s, not %s", dir, info.Mode(), want)
	}
	if owner := info.Sys().(*syscall.Stat_t).Uid; int(owner) != user {
		return fmt.Errorf("%s is of user %d, not %d", dir, owner, user)
	}
	return nil
}
